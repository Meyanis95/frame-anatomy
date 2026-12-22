/**
 * Builders for frames and demo signing. Used by the example gallery, the
 * builder tab ("re-sign") and the tests.
 *
 * DEMO KEYS ARE PUBLIC. They exist so examples carry real, verifying
 * signatures; never send value to their addresses.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bytesEqual, bytesToHex, concatBytes, hexToBytes } from './bytes';
import { parseClaim, tryParseClaim, type Frame, type FrameTx } from './frametx';
import { keccak256, sigHash40 } from './hashes';
import { APPROVE_SCOPE_MASK, CONSTANTS as C, MODE } from './specs';
import { leftPad32, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER, verifierKind } from './verifiers';

export function addressOf(privateKey: Uint8Array): Uint8Array {
  return keccak256(secp256k1.getPublicKey(privateKey, false).slice(1)).slice(12);
}

export const DEMO_KEYS = {
  sender: hexToBytes('0x8141814181418141814181418141814181418141814181418141814181418141'),
  sponsor: hexToBytes('0x5105510551055105510551055105510551055105510551055105510551055105'),
} as const;
export const DEMO_SENDER = addressOf(DEMO_KEYS.sender);
export const DEMO_SPONSOR = addressOf(DEMO_KEYS.sponsor);

export function frame(overrides: Partial<Frame> = {}): Frame {
  return {
    mode: MODE.SENDER,
    flags: 0,
    target: null,
    limits: { execution: 0n, state: 0n },
    value: 0n,
    data: new Uint8Array(0),
    ...overrides,
  };
}

export const limits = (execution: bigint, state = 0n): Frame['limits'] => ({ execution, state });

/** claim = k || m || key || msg */
export function claimBytes(key: Uint8Array, msg: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([key.length, msg.length]), key, msg);
}

/**
 * A secp256k1 proof frame for `account` over the signature hash (zero msg), or
 * over an explicit 32-byte `msg`. The 65 proof bytes start as zeros; `signDemo`
 * fills them in. The length is fixed, so the signature hash is already final.
 */
export function secp256k1ProofFrame(account: Uint8Array, msg: Uint8Array = new Uint8Array(32)): Frame {
  return frame({
    mode: MODE.PROOF,
    target: SECP256K1_VERIFIER,
    limits: limits(C.WARM_ACCESS_COST + C.SECP256K1_VERIFY_GAS),
    data: concatBytes(claimBytes(leftPad32(account), msg), new Uint8Array(C.SECP256K1_PROOF_LENGTH)),
  });
}

/** A leanSPHINCS proof frame (40-byte key, 40 zero bytes for the wide signature hash) with a placeholder signature: right shape, not a real signature. */
export function leansphincsProofFrame(publicKey: Uint8Array): Frame {
  const signature = new Uint8Array(C.LEANSPHINCS_PROOF_LENGTH);
  for (let i = 0; i < signature.length; i++) signature[i] = (i * 31 + 7) & 0xff;
  return frame({
    mode: MODE.PROOF,
    target: LEANSPHINCS_VERIFIER,
    limits: limits(C.WARM_ACCESS_COST + C.LEANSPHINCS_VERIFY_GAS),
    data: concatBytes(claimBytes(publicKey, new Uint8Array(C.LEANSPHINCS_MSG_LENGTH)), signature),
  });
}

export const selfVerify = (execution = 50_000n): Frame => frame({ mode: MODE.VERIFY, flags: APPROVE_SCOPE_MASK, limits: limits(execution) });
export const onlyVerify = (execution = 50_000n): Frame => frame({ mode: MODE.VERIFY, flags: 0x2, limits: limits(execution) });
export const pay = (target: Uint8Array, execution = 40_000n): Frame => frame({ mode: MODE.VERIFY, flags: 0x1, target, limits: limits(execution) });

export function expiryFrame(deadline: bigint): Frame {
  const data = new Uint8Array(8);
  new DataView(data.buffer).setBigUint64(0, deadline);
  return frame({ mode: MODE.VERIFY, target: hexToBytes(C.EXPIRY_VERIFIER), limits: limits(5_000n), data });
}

export function setDelegateFrame(delegate: Uint8Array, flags = 0): Frame {
  return frame({
    mode: MODE.SENDER,
    flags,
    limits: limits(15_000n, C.STATE_BYTES_PER_AUTH_BASE * C.CPSB),
    data: concatBytes(new Uint8Array([C.SET_DELEGATE_SELECTOR]), delegate),
  });
}

/** SET_KEY_SELECTOR || verifier || key, to the sender itself. Budgets the indicator write and one fresh slot per stored word. */
export function setKeyFrame(verifier: Uint8Array, key: Uint8Array): Frame {
  const words = key.length <= 43 ? 2n : 3n;
  return frame({
    mode: MODE.SENDER,
    limits: limits(80_000n, (C.STATE_BYTES_PER_AUTH_BASE + 64n * words) * C.CPSB),
    data: concatBytes(new Uint8Array([C.SET_KEY_SELECTOR]), verifier, key),
  });
}

export function tx(overrides: Partial<FrameTx> = {}): FrameTx {
  return {
    chainId: 1n,
    nonceKeys: [],
    nonce: 0n,
    sender: DEMO_SENDER,
    frames: [],
    maxFee: 10n ** 16n,
    maxPriorityFeePerGas: 5n * 10n ** 9n,
    blobVersionedHashes: [],
    ...overrides,
  };
}

/** v || r || s with v a bare recovery id and low s. */
export function signSecp256k1(msg32: Uint8Array, privateKey: Uint8Array): Uint8Array {
  return secp256k1.sign(msg32, privateKey, { prehash: false, lowS: true, format: 'recovered' });
}

/**
 * Fill in every secp256k1 proof frame whose key is the address of one of
 * `keys`. Returns the signed transaction and how many proofs were written.
 */
export function signDemo(input: FrameTx, keys: Uint8Array[] = Object.values(DEMO_KEYS)): { tx: FrameTx; signed: number } {
  const wide = sigHash40(input);
  const byAddress = new Map(keys.map((k) => [bytesToHex(leftPad32(addressOf(k))), k]));
  let signed = 0;
  const frames = input.frames.map((f) => {
    if (f.mode !== MODE.PROOF || verifierKind(f.target ?? input.sender) !== 'secp256k1') return f;
    const c = tryParseClaim(f.data);
    if ('error' in c || c.k !== 32 || c.m !== 32 || c.proof.length !== C.SECP256K1_PROOF_LENGTH) return f;
    const key = byAddress.get(bytesToHex(c.key));
    if (!key) return f;
    signed++;
    const msg = c.msgIsSigHash ? wide.slice(0, 32) : c.msg;
    return { ...f, data: concatBytes(f.data.subarray(0, c.length), signSecp256k1(msg, key)) };
  });
  return { tx: { ...input, frames }, signed };
}

/** Does this proof frame claim a signature by one of the demo keys? */
export function isDemoClaim(f: Frame): boolean {
  if (f.mode !== MODE.PROOF) return false;
  try {
    const c = parseClaim(f.data);
    return [DEMO_SENDER, DEMO_SPONSOR].some((a) => bytesEqual(c.key, leftPad32(a)));
  } catch {
    return false;
  }
}
