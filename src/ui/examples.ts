/**
 * The example gallery. Every example is built through the codec and signed
 * with the public demo keys, so the bytes are real: signatures verify, hashes
 * are the ones a node would compute. The first block follows the EIP's own
 * §Examples; the "broken" ones each violate exactly one rule.
 */
import { bigintToMinimalBytes, bytesToHex, concatBytes, hexToBytes } from '../core/bytes';
import {
  claimBytes,
  DEMO_SENDER,
  DEMO_SPONSOR,
  expiryFrame,
  frame,
  leansphincsProofFrame,
  limits,
  onlyVerify,
  pay,
  secp256k1ProofFrame,
  selfVerify,
  setDelegateFrame,
  setKeyFrame,
  signDemo,
  tx,
} from '../core/build';
import { rawFrameTx, type Frame, type FrameTx } from '../core/frametx';
import { ATOMIC_BATCH_FLAG, CONSTANTS as C, MODE } from '../core/specs';
import { LEANSPHINCS_VERIFIER } from '../core/verifiers';

export interface Example {
  id: string;
  title: string;
  blurb: string;
  /** set on deliberately broken examples: the id of the rule row that must fail */
  brokenRule?: string;
  /** what is wrong, in words */
  broken?: string;
  /** valid, but not eligible for the public mempool */
  privateOnly?: boolean;
  hex: string;
}

const addr = (h: string): Uint8Array => hexToBytes(h);
const DEST = addr('0x00000000000000000000000000000000000d057a');
const TOKEN = addr('0x00000000000000000000000000000000000070ce');
const DEX = addr('0x0000000000000000000000000000000000000de4');
const FACTORY = addr(C.FACTORY_ADDRESS);
const WALLET_IMPL = addr('0x00000000000000000000000000000000000a11e7');
const STARK_VERIFIER = addr('0x0000000000000000000000000000000000057a4c');
const APP = addr('0x0000000000000000000000000000000000000a99');

const pad32 = (b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
};
const u256 = (x: bigint): Uint8Array => pad32(bigintToMinimalBytes(x));
/** selector || abi-encoded words */
const call = (selector: string, ...words: Uint8Array[]): Uint8Array => concatBytes(hexToBytes(selector), ...words.map(pad32));

const erc20Transfer = (to: Uint8Array, amount: bigint): Uint8Array => call('0xa9059cbb', to, u256(amount));
const erc20Approve = (spender: Uint8Array, amount: bigint): Uint8Array => call('0x095ea7b3', spender, u256(amount));

/** A leanSPHINCS public key: 20-byte PK.seed || 20-byte PK.root. */
const LEAN_PK = new Uint8Array(C.LEANSPHINCS_KEY_LENGTH).map((_, i) => 0xa0 + (i % 16));

/** EIP-8141 §Data Efficiency: the 258-byte basic ETH transfer. */
export function basicTransfer(): FrameTx {
  return tx({
    nonce: 256n,
    frames: [
      secp256k1ProofFrame(DEMO_SENDER),
      selfVerify(50_000n),
      frame({ mode: MODE.SENDER, target: DEST, limits: limits(10_000n), value: 10n ** 12n }),
    ],
  });
}

const deployFrame = (): Frame =>
  frame({ mode: MODE.DEFAULT, target: FACTORY, limits: limits(100_000n, 500_000n), data: new Uint8Array(100).fill(0x5b) });

/** §Data Efficiency "Adding a deployment frame": 397 bytes. */
export function withDeploy(): FrameTx {
  const t = basicTransfer();
  return { ...t, frames: [t.frames[0]!, deployFrame(), t.frames[1]!, t.frames[2]!] };
}

/** §Data Efficiency "Adding a sponsor instead": 426 bytes. */
export function withSponsor(): FrameTx {
  const t = basicTransfer();
  return {
    ...t,
    frames: [
      t.frames[0]!,
      onlyVerify(50_000n),
      pay(DEMO_SPONSOR, 100_000n),
      frame({ mode: MODE.SENDER, target: TOKEN, limits: limits(100_000n), data: erc20Transfer(DEMO_SPONSOR, 1_000_000n) }),
      t.frames[2]!,
      frame({ mode: MODE.DEFAULT, target: DEMO_SPONSOR, limits: limits(100_000n) }),
    ],
  };
}

const sign = (t: FrameTx): string => bytesToHex(rawFrameTx(signDemo(t).tx), false);
const unsigned = (t: FrameTx): string => bytesToHex(rawFrameTx(t), false);

function mutate(t: FrameTx, index: number, patch: Partial<Frame>): FrameTx {
  return { ...t, frames: t.frames.map((f, i) => (i === index ? { ...f, ...patch } : f)) };
}

function build(): Example[] {
  const transfer = basicTransfer();
  const signedTransfer = signDemo(transfer).tx;

  const simple = tx({
    nonce: 7n,
    frames: [secp256k1ProofFrame(DEMO_SENDER), selfVerify(), frame({ mode: MODE.SENDER, target: APP, limits: limits(80_000n), data: call('0x12345678', u256(42n)) })],
  });

  const atomic = tx({
    nonce: 8n,
    frames: [
      secp256k1ProofFrame(DEMO_SENDER),
      selfVerify(),
      frame({ mode: MODE.SENDER, flags: ATOMIC_BATCH_FLAG, target: TOKEN, limits: limits(60_000n, 97_920n), data: erc20Approve(DEX, 10n ** 18n) }),
      frame({ mode: MODE.SENDER, target: DEX, limits: limits(200_000n, 97_920n), data: call('0x5c11d795', u256(10n ** 18n), u256(1n)) }),
    ],
  });

  // Sponsored, with a code-less sponsor: its default code approves payment on its own secp256k1 claim.
  const sponsored = tx({
    nonce: 9n,
    frames: [
      secp256k1ProofFrame(DEMO_SENDER),
      secp256k1ProofFrame(DEMO_SPONSOR),
      onlyVerify(40_000n),
      pay(DEMO_SPONSOR, 40_000n),
      frame({ mode: MODE.SENDER, target: TOKEN, limits: limits(60_000n), data: erc20Transfer(DEMO_SPONSOR, 2_500_000n) }),
      frame({ mode: MODE.SENDER, target: APP, limits: limits(120_000n), data: call('0x12345678', u256(1n)) }),
      frame({ mode: MODE.DEFAULT, target: DEMO_SPONSOR, limits: limits(30_000n) }),
    ],
  });

  const migrate = tx({
    nonce: 10n,
    frames: [
      secp256k1ProofFrame(DEMO_SENDER),
      leansphincsProofFrame(LEAN_PK),
      selfVerify(),
      setDelegateFrame(WALLET_IMPL, ATOMIC_BATCH_FLAG),
      frame({ mode: MODE.SENDER, limits: limits(80_000n, 97_920n), data: call('0x1626ba7e', LEAN_PK.subarray(0, 32), LEAN_PK.subarray(32)) }),
    ],
  });

  // Example 1d: stay on the default code, but answer to a leanSPHINCS key from now on.
  const setKey = tx({
    nonce: 14n,
    frames: [secp256k1ProofFrame(DEMO_SENDER), leansphincsProofFrame(LEAN_PK), selfVerify(), setKeyFrame(LEANSPHINCS_VERIFIER, LEAN_PK)],
  });

  const starkClaim = claimBytes(pad32(hexToBytes('0x5052304752414d')), new Uint8Array(32).fill(0xc4));
  const pqStark = tx({
    nonce: 11n,
    frames: [
      leansphincsProofFrame(LEAN_PK),
      frame({ mode: MODE.PROOF, target: STARK_VERIFIER, limits: limits(2_500_000n), data: concatBytes(starkClaim, new Uint8Array(900).map((_, i) => (i * 13 + 5) & 0xff)) }),
      selfVerify(60_000n),
      frame({ mode: MODE.SENDER, target: APP, limits: limits(150_000n), data: call('0x12345678', u256(7n)) }),
    ],
  });

  const expiring = tx({
    nonce: 12n,
    frames: [secp256k1ProofFrame(DEMO_SENDER), expiryFrame(1_798_761_600n), selfVerify(), frame({ mode: MODE.SENDER, target: DEST, limits: limits(10_000n), value: 10n ** 15n })],
  });

  const blobs = tx({
    nonce: 13n,
    maxFee: 5n * 10n ** 16n,
    frames: [secp256k1ProofFrame(DEMO_SENDER), selfVerify(), frame({ mode: MODE.SENDER, target: APP, limits: limits(60_000n), data: call('0xb10b0000', u256(2n)) })],
    blobVersionedHashes: [1, 2].map((n) => {
      const h = new Uint8Array(32).fill(n);
      h[0] = C.VERSIONED_HASH_VERSION_KZG;
      return h;
    }),
  });

  // ---- broken twins of the basic transfer ----
  const wrongSigner = (() => {
    const t = signDemo(transfer).tx;
    // signed by the sender, then the claim is rewritten to name the sponsor
    const data = t.frames[0]!.data.slice();
    data.set(pad32(DEMO_SPONSOR), 2);
    return mutate(t, 0, { data });
  })();

  const highS = (() => {
    const data = signedTransfer.frames[0]!.data.slice();
    const sStart = data.length - 32;
    let s = 0n;
    for (const b of data.subarray(sStart)) s = (s << 8n) | BigInt(b);
    const flipped = (C.SECP256K1N - s).toString(16).padStart(64, '0');
    data.set(hexToBytes(flipped), sStart);
    data[data.length - 65] = data[data.length - 65]! ^ 1; // the matching recovery id: still the right signer, wrong encoding
    return mutate(signedTransfer, 0, { data });
  })();

  const tamperedAfterSigning = mutate(signedTransfer, 2, { value: 10n ** 18n });

  return [
    {
      id: 'eth-transfer',
      title: 'ETH transfer (the 258-byte example from the EIP)',
      blurb:
        'The basic transaction of §Data Efficiency, byte for byte: a PROOF frame carrying the sender\'s secp256k1 signature, a VERIFY frame where the account approves execution and payment, and a SENDER frame that moves 10^12 wei. The sender has no code, so the default code runs in frame 1 and finds the claim proven by frame 0.',
      hex: sign(transfer),
    },
    {
      id: 'simple-call',
      title: 'Simple transaction (Example 1)',
      blurb: 'Proof, self-verify, one call as the sender. The shape almost every transaction from a single-key account has.',
      hex: sign(simple),
    },
    {
      id: 'deploy',
      title: 'Deploy the account first (Example 1b)',
      blurb:
        'A DEFAULT frame calls a factory to deploy the sender\'s code before validation. The proof frame still comes first: it runs before the account exists, so its verifier is a protocol verifier, not the new account. Note the state budget: code deposit is state gas, declared separately from execution gas. Valid, and 397 bytes as the EIP computes. The public mempool admits a deploy frame only if its salt and initcode create tx.sender and the whole prefix fits the validation gas limits; this one carries placeholder data and declares more gas than that.',
      privateOnly: true,
      hex: sign(withDeploy()),
    },
    {
      id: 'atomic-batch',
      title: 'Atomic approve + swap (Example 2)',
      blurb:
        'Frames 2 and 3 form an atomic batch: frame 2 carries ATOMIC_BATCH_FLAG, frame 3 ends the batch. If the swap reverts, the ERC-20 approval is rolled back with it.',
      hex: sign(atomic),
    },
    {
      id: 'sponsored',
      title: 'Sponsored transaction (Example 3)',
      blurb:
        'The sender approves execution only (flags 0x2); a second VERIFY frame targets the sponsor, which approves payment (flags 0x1). Here the sponsor is an account without code, so it needs its own secp256k1 proof frame. Then the user pays the sponsor in tokens, makes the call, and the sponsor runs a post-op. Valid, but the public mempool only admits senders that pay for themselves.',
      privateOnly: true,
      hex: sign(sponsored),
    },
    {
      id: 'migrate-pq',
      title: 'Move an account to a post-quantum wallet (Example 1c)',
      blurb:
        'Frame 3 is the set-delegate operation: it turns the account\'s ECDSA key off and delegates to a wallet. Frame 4 already runs that wallet, which stores the new leanSPHINCS key after testing the claim of frame 1 with HASCLAIM. The two form an atomic batch, so a failed setup undoes the delegation. The leanSPHINCS signature here is a placeholder of the right length.',
      hex: sign(migrate),
    },
    {
      id: 'set-key',
      title: 'Move an account to a post-quantum key, no wallet (Example 1d)',
      blurb:
        'Frame 3 is the set-key operation of the default code. It tests the claims of frames 0 and 1, turns the ECDSA key off for good, and stores LEANSPHINCS_VERIFIER and the new 40-byte key in the account\'s own storage. Later transactions need only a proof of that key. The leanSPHINCS claim signs the 40-byte signature hash; its signature here is a placeholder of the right length.',
      hex: sign(setKey),
    },
    {
      id: 'pq-stark',
      title: 'Post-quantum account with an application proof (Example 4)',
      blurb:
        'Two proof frames: a leanSPHINCS signature over the signature hash, and a STARK checked by a contract verifier whose key names the proven program and whose msg commits to the public inputs. The application calls HASCLAIM and never sees the STARK. Valid, but the public mempool admits protocol verifiers only, so this never travels it.',
      privateOnly: true,
      hex: unsigned(pqStark),
    },
    {
      id: 'expiry',
      title: 'With an expiry deadline',
      blurb:
        'An expiry verifier frame: a VERIFY frame targeting the expiry verifier contract with an 8-byte deadline. It is the only time dependency the public mempool admits, and it sits between the proof frames and the sender\'s VERIFY frame.',
      hex: sign(expiring),
    },
    {
      id: 'blobs',
      title: 'Carrying two blobs',
      blurb: 'Blobs are optional on a frame transaction. There is no separate blob fee cap: blob gas is paid out of the single max_fee budget. Open the gas tab and enter base fees to see the split.',
      hex: sign(blobs),
    },
    {
      id: 'x-nonce-keys',
      title: 'nonce_keys not empty',
      blurb: 'The basic transfer with a key in the reserved nonce_keys list.',
      broken: 'nonce_keys must be the empty list',
      brokenRule: 'nonce-keys-empty',
      hex: sign({ ...transfer, nonceKeys: [1n] }),
    },
    {
      id: 'x-wrong-signer',
      title: 'Claim names someone who did not sign',
      blurb: 'The signature is the sender\'s, but the claim\'s key was changed to another address.',
      broken: 'the recovered signer does not match the key in the claim',
      brokenRule: 'proof-0',
      hex: unsigned(wrongSigner),
    },
    {
      id: 'x-high-s',
      title: 'High-s signature',
      blurb: 'The same signature with s replaced by n - s and the recovery id flipped: it still recovers the sender, but it is the non-canonical encoding.',
      broken: 's is above n/2',
      brokenRule: 'proof-0',
      hex: unsigned(highS),
    },
    {
      id: 'x-tampered',
      title: 'Edited after signing',
      blurb: 'The transfer amount was raised after the sender signed. The signature hash covers every frame, so the old signature now recovers a different address.',
      broken: 'the signature no longer matches the signature hash',
      brokenRule: 'proof-0',
      hex: unsigned(tamperedAfterSigning),
    },
    {
      id: 'x-proof-late',
      title: 'Proof frame after a VERIFY frame',
      blurb: 'The proof frame was moved behind the frame that needs its claim.',
      broken: 'proof frames must lead the frame list',
      brokenRule: 'proofs-lead',
      hex: sign({ ...transfer, frames: [transfer.frames[1]!, transfer.frames[0]!, transfer.frames[2]!] }),
    },
    {
      id: 'x-proof-gas',
      title: 'Proof frame one gas short',
      blurb: 'The proof frame budgets 3,099 gas. The verifier costs 3,000 after the 100-gas entry access.',
      broken: 'the execution limit does not cover the verifier',
      brokenRule: 'proof-gas-0',
      hex: sign(mutate(transfer, 0, { limits: limits(3_099n) })),
    },
    {
      id: 'x-value-verify',
      title: 'Value on a VERIFY frame',
      blurb: 'The VERIFY frame carries 1 wei.',
      broken: 'only SENDER frames may carry value',
      brokenRule: 'value-sender-only',
      hex: sign(mutate(transfer, 1, { value: 1n })),
    },
    {
      id: 'x-batch-last',
      title: 'ATOMIC_BATCH on the last frame',
      blurb: 'The final frame sets ATOMIC_BATCH_FLAG with nothing after it to batch with.',
      broken: 'a batch needs a following frame',
      brokenRule: 'atomic-shape',
      hex: sign(mutate(transfer, 2, { flags: ATOMIC_BATCH_FLAG })),
    },
    {
      id: 'x-no-payer',
      title: 'Nobody can pay',
      blurb: 'The VERIFY frame may only approve execution (flags 0x2) and no other frame may approve payment.',
      broken: 'payer can never be set',
      brokenRule: 'payer-reachable',
      hex: sign(mutate(transfer, 1, { flags: 0x2 })),
    },
    {
      id: 'x-verify-gas',
      title: 'Prefix over MAX_VERIFY_GAS (valid, not propagated)',
      blurb: 'The VERIFY frame budgets 150,000 gas. Nothing is invalid, but a public-mempool node will not simulate that much for free.',
      broken: 'the validation prefix exceeds MAX_VERIFY_GAS',
      brokenRule: 'max-verify-gas',
      privateOnly: true,
      hex: sign(mutate(transfer, 1, { limits: limits(150_000n) })),
    },
  ];
}

export const EXAMPLES: Example[] = build();
