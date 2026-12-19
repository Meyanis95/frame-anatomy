/** Unit tests for the parts the gallery does not pin down by itself: gas by hand, rule edges, verifiers, scan. */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { bytesToHex, concatBytes, hexToBytes } from './bytes';
import { claimBytes, DEMO_KEYS, DEMO_SENDER, expiryFrame, frame, limits, onlyVerify, pay, secp256k1ProofFrame, selfVerify, signDemo, signSecp256k1, tx } from './build';
import { claimLength, ClaimError, decodeFrameTx, FrameTxDecodeError, rawFrameTx, resolveClaim } from './frametx';
import { feeBudget, gasBreakdown } from './gas';
import { sigHash, sigHash40, txHash } from './hashes';
import { evaluate, recognizePrefix } from './rules';
import { scanBytecode } from './scan';
import { MODE } from './specs';
import { leftPad32, secp256k1Verifier } from './verifiers';

const A = (b: number): Uint8Array => new Uint8Array(20).fill(b);
const failing = (t: ReturnType<typeof tx>): string[] =>
  evaluate(t)
    .rows.filter((r) => r.status === 'fail')
    .map((r) => r.id);

describe('gas, worked by hand', () => {
  const key = new Uint8Array(32);
  key[31] = 1;
  const t = tx({
    sender: A(0x11),
    frames: [
      // claim: 3 non-zero bytes (0x20, 0x20, 0x01) + 63 zero bytes = 75 tokens; 10 proof bytes at 4 = 40 tokens
      frame({ mode: MODE.PROOF, target: A(0x22), limits: limits(1000n), data: concatBytes(claimBytes(key, new Uint8Array(32)), new Uint8Array(10)) }),
      frame({ mode: MODE.SENDER, target: A(0x33), limits: limits(2000n, 500n), value: 1n }),
    ],
  });
  const g = gasBreakdown(t);

  it('intrinsic = 9000 + 2 x 475 + 4 x 115 + 6000', () => {
    expect(g.frames[0]!.dataTokens).toBe(115n);
    expect(g.frameDataCost).toBe(460n);
    expect(g.valueTransferCost).toBe(6000n);
    expect(g.intrinsic).toBe(16_410n);
  });
  it('standard limit, floor over encoded frame bytes, max_gas', () => {
    expect(g.frames.map((f) => f.encodedBytes)).toEqual([109, 33]);
    expect(g.standardGasLimit).toBe(19_910n);
    expect(g.calldataFloorGas).toBe(9000n + 64n * 142n);
    expect(g.maxGas).toBe(19_910n);
    expect(g.floorBinds).toBe(false);
  });
  it('the floor binds for a data-heavy transaction, and state gas sits on top of it', () => {
    const heavy = tx({ frames: [frame({ mode: MODE.SENDER, target: A(0x33), limits: limits(0n, 700n), data: new Uint8Array(2000) })] });
    const h = gasBreakdown(heavy);
    expect(h.floorBinds).toBe(true);
    expect(h.maxGas).toBe(h.calldataFloorGas + 700n);
  });
  it('value to the sender itself, or with an empty target, costs nothing extra', () => {
    const self = tx({ sender: A(0x11), frames: [frame({ target: A(0x11), value: 5n }), frame({ target: null, value: 5n })] });
    expect(gasBreakdown(self).valueTransferCost).toBe(0n);
  });
  it('fee budget', () => {
    const f = feeBudget({ ...t, maxFee: 300_000n, maxPriorityFeePerGas: 2n }, g, 10n, 0n);
    expect(f.requiredMaxFee).toBe(199_100n);
    expect(f.maxPriorityFee).toBe(39_820n); // 2 x max_gas, below the 100,900 of headroom
    expect(f.maxCost).toBe(238_920n);
    expect(f.gasPrice).toBe(12n);
    const tight = feeBudget({ ...t, maxFee: 200_000n, maxPriorityFeePerGas: 2n }, g, 10n, 0n);
    expect(tight.maxPriorityFee).toBe(900n); // capped by what the budget leaves
    expect(tight.maxCost).toBe(200_000n);
    expect(feeBudget({ ...t, maxFee: 199_099n }, g, 10n, 0n).covered).toBe(false);
  });
});

describe('claims', () => {
  it('claim_length bounds', () => {
    expect(() => claimLength(new Uint8Array(1))).toThrow(ClaimError);
    expect(() => claimLength(concatBytes(new Uint8Array([31, 32]), new Uint8Array(63).fill(1)))).toThrow(/k = 31/);
    expect(() => claimLength(concatBytes(new Uint8Array([32, 65]), new Uint8Array(97).fill(1)))).toThrow(/m = 65/);
    expect(() => claimLength(concatBytes(new Uint8Array([32, 32]), new Uint8Array(64)))).toThrow(/all zero/);
    expect(() => claimLength(concatBytes(new Uint8Array([32, 32]), new Uint8Array(63).fill(1)))).toThrow(/shorter/);
    expect(claimLength(concatBytes(new Uint8Array([64, 64]), new Uint8Array(128).fill(1)))).toBe(130);
  });
  it('only a zero msg of 32 or 40 bytes resolves to the signature hash', () => {
    const wide = new Uint8Array(40).fill(0xee);
    const k = new Uint8Array(32).fill(1);
    expect(resolveClaim(claimBytes(k, new Uint8Array(32)), wide).slice(34)).toEqual(wide.slice(0, 32));
    expect(resolveClaim(claimBytes(k, new Uint8Array(40)), wide).slice(34)).toEqual(wide);
    expect(resolveClaim(claimBytes(k, new Uint8Array(41)), wide).slice(34)).toEqual(new Uint8Array(41)); // literal
  });
  it('resolved claims match the EIP vectors that list them', () => {
    const vectors = JSON.parse(readFileSync(new URL('../../fixtures/transaction-hash-vectors.json', import.meta.url), 'utf8')) as {
      name: string;
      rawTransaction: string;
      resolvedClaims?: string[];
    }[];
    const withClaims = vectors.filter((v) => v.resolvedClaims);
    expect(withClaims.length).toBeGreaterThan(0);
    for (const v of withClaims) {
      const { tx: t } = decodeFrameTx(hexToBytes(v.rawTransaction));
      const wide = sigHash40(t);
      const got = t.frames.filter((f) => f.mode === MODE.PROOF).map((f) => bytesToHex(resolveClaim(f.data, wide)));
      expect(got, v.name).toEqual(v.resolvedClaims);
    }
  });
});

describe('hash properties', () => {
  const signed = signDemo(tx({ frames: [secp256k1ProofFrame(DEMO_SENDER), selfVerify(), frame({ target: A(0x33), limits: limits(1n) })] })).tx;
  const swapProof = (bytes: Uint8Array): typeof signed => ({
    ...signed,
    frames: signed.frames.map((f, i) => (i === 0 ? { ...f, data: concatBytes(f.data.subarray(0, 66), bytes) } : f)),
  });
  it('replacing a proof with another of the same length keeps sig_hash and changes tx_hash', () => {
    const other = swapProof(new Uint8Array(65).fill(7));
    expect(sigHash(other)).toEqual(sigHash(signed));
    expect(txHash(other)).not.toEqual(txHash(signed));
  });
  it('changing the length of a proof changes sig_hash', () => {
    expect(sigHash(swapProof(new Uint8Array(66)))).not.toEqual(sigHash(signed));
  });
  it('the 40-byte hash extends the 32-byte one', () => {
    expect(sigHash40(signed).slice(0, 32)).toEqual(sigHash(signed));
  });
});

describe('secp256k1 verifier', () => {
  const msg = new Uint8Array(32).fill(9);
  const sig = signSecp256k1(msg, DEMO_KEYS.sender);
  const input = (key: Uint8Array, s: Uint8Array = sig): Uint8Array => concatBytes(new Uint8Array([32, 32]), key, msg, s);
  it('accepts the signer', () => {
    const r = secp256k1Verifier(input(leftPad32(DEMO_SENDER)));
    expect(r.ok).toBe(true);
    expect(r.recovered).toBe(bytesToHex(DEMO_SENDER));
  });
  it('rejects another key, v = 27, wrong lengths', () => {
    expect(secp256k1Verifier(input(leftPad32(A(1)))).ok).toBe(false);
    const v27 = sig.slice();
    v27[0] = 27 + v27[0]!;
    expect(secp256k1Verifier(input(leftPad32(DEMO_SENDER), v27)).ok).toBe(false);
    expect(secp256k1Verifier(input(leftPad32(DEMO_SENDER)).slice(0, 130)).ok).toBe(false);
    const k33 = concatBytes(new Uint8Array([33, 32]), new Uint8Array(33).fill(1), msg, sig).slice(0, 131);
    expect(secp256k1Verifier(k33).ok).toBe(false);
  });
});

describe('rules', () => {
  const base = (): ReturnType<typeof tx> => tx({ frames: [secp256k1ProofFrame(DEMO_SENDER), selfVerify(), frame({ target: A(0x33), limits: limits(21_000n) })] });
  const sign = (t: ReturnType<typeof tx>): ReturnType<typeof tx> => signDemo(t).tx;

  it('a healthy transaction fails nothing', () => expect(failing(sign(base()))).toEqual([]));
  it('an unsigned proof fails its claim', () => expect(failing(base())).toEqual(['proof-0']));
  it('a malformed claim leaves no signature hash', () => {
    const t = base();
    t.frames[0] = { ...t.frames[0]!, data: new Uint8Array([32, 32, 1]) };
    const ev = evaluate(t);
    expect('error' in ev.hashes).toBe(true);
    expect(failing(t)).toEqual(['claim-0']);
  });
  it('a SENDER frame before any execution approval', () => {
    const t = base();
    t.frames = [t.frames[0]!, t.frames[2]!, t.frames[1]!];
    expect(failing(sign(t))).toContain('sender-approved');
  });
  it('a pay frame before the frame that approves execution cannot pay', () => {
    const t = tx({ frames: [secp256k1ProofFrame(DEMO_SENDER), pay(A(0x44)), onlyVerify()] });
    expect(failing(sign(t))).toContain('payer-reachable');
  });
  it('approval scope on a batch frame, reserved flags, execution scope on a foreign target', () => {
    const t = base();
    t.frames.push(frame({ target: A(0x33), flags: 0x4 | 0x1 }), frame({ target: A(0x33) }));
    expect(failing(sign(t))).toContain('atomic-no-scope');
    const r = base();
    r.frames[2] = { ...r.frames[2]!, flags: 0x8 };
    expect(failing(sign(r))).toContain('flags-reserved');
    const e = base();
    e.frames[1] = { ...e.frames[1]!, target: A(0x55) };
    expect(failing(sign(e))).toContain('exec-scope-target');
  });
  it('proof frame fields that must be zero', () => {
    const t = base();
    t.frames[0] = { ...t.frames[0]!, limits: limits(3100n, 1n) };
    expect(failing(sign(t))).toContain('proof-zero-fields');
  });
  it('expiry frame shape and uniqueness', () => {
    const t = tx({ frames: [secp256k1ProofFrame(DEMO_SENDER), expiryFrame(5n), selfVerify()] });
    expect(failing(sign(t))).toEqual([]);
    const two = { ...t, frames: [t.frames[0]!, expiryFrame(5n), expiryFrame(6n), t.frames[2]!] };
    expect(failing(sign(two))).toContain('expiry-single');
    const bad = { ...t, frames: [t.frames[0]!, { ...expiryFrame(5n), data: new Uint8Array(7) }, t.frames[2]!] };
    expect(failing(sign(bad))).toContain('expiry-shape');
  });
  it('EIP-7825 cap and the fee check', () => {
    const t = base();
    t.frames[2] = { ...t.frames[2]!, limits: limits(17_000_000n) };
    expect(failing(sign(t))).toContain('tx-gas-cap');
    const cheap = sign({ ...base(), maxFee: 1n });
    expect(evaluate(cheap, { maxVerifyGas: 100_000n, baseFeePerGas: 1n, blobBaseFee: 0n }).rows.find((r) => r.id === 'fee-covers')!.status).toBe('fail');
    expect(evaluate(cheap).rows.find((r) => r.id === 'fee-covers')!.status).toBe('stateful');
  });
  it('MAX_VERIFY_GAS is a parameter, and a mempool failure is not invalidity', () => {
    const t = sign(base());
    const ev = evaluate(t, { maxVerifyGas: 10_000n, baseFeePerGas: null, blobBaseFee: null });
    expect(ev.invalid).toBe(false);
    expect(ev.mempoolIneligible).toBe(true);
  });
});

describe('prefix recognition', () => {
  const shape = (frames: ReturnType<typeof frame>[]): string => {
    const r = recognizePrefix(tx({ frames }));
    return 'prefix' in r ? `${r.prefix.shape} @${r.prefix.endIndex}` : 'none';
  };
  const proof = secp256k1ProofFrame(DEMO_SENDER);
  const deploy = frame({ mode: MODE.DEFAULT, target: A(0x66), limits: limits(1n) });
  const call = frame({ target: A(0x33) });
  it('the four shapes, behind proofs and an expiry frame', () => {
    expect(shape([selfVerify()])).toBe('self_verify @0');
    expect(shape([proof, proof, expiryFrame(1n), selfVerify(), call])).toBe('self_verify @3');
    expect(shape([proof, deploy, selfVerify()])).toBe('deploy + self_verify @2');
    expect(shape([proof, onlyVerify(), pay(A(0x44)), call])).toBe('only_verify + pay @2');
    expect(shape([deploy, onlyVerify(), pay(A(0x44))])).toBe('deploy + only_verify + pay @2');
  });
  it('everything else is unrecognized', () => {
    expect(shape([proof, call])).toBe('none');
    expect(shape([proof, onlyVerify(), call])).toBe('none');
    expect(shape([proof, selfVerify(), expiryFrame(1n)])).toBe('self_verify @1'); // recognized, but the late VERIFY fails rule 8
    expect(failing(signDemo(tx({ frames: [proof, selfVerify(), expiryFrame(1n)] })).tx)).toContain('no-verify-after');
    expect(shape([proof, expiryFrame(1n), expiryFrame(2n), selfVerify()])).toBe('none');
  });
});

describe('decoder', () => {
  it('rejects the pre-PROOF-frame envelope and other malformed input', () => {
    expect(() => decodeFrameTx(hexToBytes('0x02c0'))).toThrow(FrameTxDecodeError);
    expect(() => decodeFrameTx(hexToBytes('0x06c0'))).toThrow(/7 items/);
  });
  it('rejects non-minimal integers', () => {
    const raw = rawFrameTx(tx({ nonce: 1n, frames: [selfVerify()] }));
    // nonce is the single byte 0x01 right after chain_id (0x01) and nonce_keys (0xc0); 0x00 is a non-minimal zero
    const at = raw.indexOf(0xc0, 2) + 1;
    expect(raw[at]).toBe(0x01);
    const bad = raw.slice();
    bad[at] = 0x00;
    expect(() => decodeFrameTx(bad)).toThrow(/non-minimal/);
  });
});

describe('bytecode scan', () => {
  it('the canonical expiry verifier only trips TIMESTAMP, conditionally', () => {
    const r = scanBytecode(hexToBytes('0x60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd'), 'validation');
    expect(r.findings.map((f) => [f.name, f.severity])).toEqual([['TIMESTAMP', 'conditional']]);
  });
  it('skips PUSH data and allows GAS before a call', () => {
    expect(scanBytecode(hexToBytes('0x6042' + '7f' + '42'.repeat(32) + '5af1' + '00'), 'validation').findings).toEqual([]);
    expect(scanBytecode(hexToBytes('0x5a00'), 'validation').findings.map((f) => f.name)).toEqual(['GAS']);
  });
  it('pure context: no context reads, no calls except STATICCALL, no delegated verifier', () => {
    const r = scanBytecode(hexToBytes('0x3033545afa5af100'), 'pure');
    expect(r.findings.map((f) => f.name)).toEqual(['ADDRESS', 'CALLER', 'SLOAD', 'STATICCALL', 'CALL']);
    expect(scanBytecode(hexToBytes('0xef0100' + '11'.repeat(20)), 'pure').notes.length).toBe(1);
  });
});
