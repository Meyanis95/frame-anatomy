/**
 * Proof-frame evaluation (§Proof Frames, §Protocol Verifiers).
 *
 * A proof frame asserts a claim (verifier, key, msg) and carries the proof.
 * What a browser can say depends on the verifier:
 *  - SECP256K1_VERIFIER: fully evaluated here (the spec's `secp256k1_verifier`).
 *  - LEANSPHINCS_VERIFIER: input shape is checked (40-byte key, 40-byte msg); the hash-based verification
 *    itself is NOT implemented here, so the claim is reported as unverified.
 *  - any other target: a contract verifier, run by a node in the pure context.
 *    It reads no state, but it needs the contract's code, which we do not have.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bytesEqual, bytesToBigint, bytesToHex, concatBytes, hexToBytes } from './bytes';
import { resolveClaim, resolvedTarget, tryParseClaim, type Claim, type Frame, type FrameTx } from './frametx';
import { keccak256 } from './hashes';
import { CONSTANTS as C, MODE } from './specs';

export const SECP256K1_VERIFIER = hexToBytes(C.SECP256K1_VERIFIER);
export const LEANSPHINCS_VERIFIER = hexToBytes(C.LEANSPHINCS_VERIFIER);
export const EXPIRY_VERIFIER = hexToBytes(C.EXPIRY_VERIFIER);

export type VerifierKind = 'secp256k1' | 'leansphincs' | 'contract';

export function verifierKind(target: Uint8Array): VerifierKind {
  if (bytesEqual(target, SECP256K1_VERIFIER)) return 'secp256k1';
  if (bytesEqual(target, LEANSPHINCS_VERIFIER)) return 'leansphincs';
  return 'contract';
}

/** Minimum `limits.execution` for a protocol-verifier proof frame: warm entry access + native verification. */
export function protocolVerifierMinGas(kind: VerifierKind): bigint | null {
  if (kind === 'secp256k1') return C.WARM_ACCESS_COST + C.SECP256K1_VERIFY_GAS;
  if (kind === 'leansphincs') return C.WARM_ACCESS_COST + C.LEANSPHINCS_VERIFY_GAS;
  return null;
}

export function leftPad32(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
}

export interface Check {
  label: string;
  ok: boolean;
  detail?: string;
}

export interface ProofVerdict {
  frameIndex: number;
  verifier: Uint8Array;
  kind: VerifierKind;
  claim: Claim | null;
  claimError?: string;
  /** the claim as the verifier and HASCLAIM see it: zero msg replaced by the signature hash */
  resolvedClaim: Uint8Array | null;
  checks: Check[];
  /** holds / fails are real verdicts; unverified = right shape, crypto not run here; contract = a node must run the verifier */
  status: 'holds' | 'fails' | 'unverified' | 'contract';
  /** recovered signer address, secp256k1 only */
  recovered?: string;
}

/** The spec's `secp256k1_verifier(input)`, returning each step. `input` = resolved claim || proof. */
export function secp256k1Verifier(input: Uint8Array): { ok: boolean; checks: Check[]; recovered?: string } {
  const checks: Check[] = [];
  const push = (label: string, ok: boolean, detail?: string): boolean => {
    checks.push({ label, ok, ...(detail ? { detail } : {}) });
    return ok;
  };
  if (!push('input is 131 bytes: 2 + key(32) + msg(32) + v(1) + r(32) + s(32)', input.length === 131, `${input.length} bytes`))
    return { ok: false, checks };
  if (!push('length bytes are k = 32, m = 32', input[0] === 32 && input[1] === 32, `k = ${input[0]}, m = ${input[1]}`))
    return { ok: false, checks };
  const key = input.subarray(2, 34);
  const msg = input.subarray(34, 66);
  const v = input[66]!;
  const r = bytesToBigint(input.subarray(67, 99));
  const s = bytesToBigint(input.subarray(99, 131));
  const vOk = push('v is a bare recovery id (0 or 1)', v <= 1, `v = ${v}`);
  const rOk = push('0 < r < SECP256K1N', r > 0n && r < C.SECP256K1N);
  const sOk = push('low-s: 0 < s <= SECP256K1N / 2 (EIP-2)', s > 0n && s <= C.SECP256K1N / 2n);
  if (!vOk || !rOk || !sOk) return { ok: false, checks };
  try {
    const sig = secp256k1.Signature.fromBytes(input.slice(67, 131)).addRecoveryBit(v);
    const pub = sig.recoverPublicKey(msg).toBytes(false);
    const signer = keccak256(pub.slice(1)).slice(12);
    const recovered = bytesToHex(signer);
    const ok = push('key == leftpad32(recovered signer)', bytesEqual(key, leftPad32(signer)), `recovered ${recovered}`);
    return { ok, checks, recovered };
  } catch (e) {
    push('public key recovery succeeds', false, e instanceof Error ? e.message : String(e));
    return { ok: false, checks };
  }
}

/** Shape checks of `leansphincs_verifier(input)`; the signature itself is not verified here. */
export function leansphincsShape(input: Uint8Array): { ok: boolean; checks: Check[] } {
  const checks: Check[] = [];
  const k = C.LEANSPHINCS_KEY_LENGTH;
  const m = C.LEANSPHINCS_MSG_LENGTH;
  const total = 2 + k + m + C.LEANSPHINCS_PROOF_LENGTH;
  const a = input.length === total;
  checks.push({ label: `input is ${total} bytes: 2 + key(${k}) + msg(${m}) + signature(${C.LEANSPHINCS_PROOF_LENGTH})`, ok: a, detail: `${input.length} bytes` });
  const b = input[0] === k && input[1] === m;
  checks.push({ label: `length bytes are k = ${k}, m = ${m}`, ok: b, detail: `k = ${input[0]}, m = ${input[1]}` });
  return { ok: a && b, checks };
}

export function evaluateProofFrame(tx: FrameTx, frame: Frame, frameIndex: number, sigHash40: Uint8Array | null): ProofVerdict {
  const verifier = resolvedTarget(tx, frame);
  const kind = verifierKind(verifier);
  const parsed = tryParseClaim(frame.data);
  if ('error' in parsed)
    return { frameIndex, verifier, kind, claim: null, claimError: parsed.error, resolvedClaim: null, checks: [], status: 'fails' };
  if (!sigHash40)
    return { frameIndex, verifier, kind, claim: parsed, resolvedClaim: null, checks: [], status: kind === 'contract' ? 'contract' : 'fails' };
  const resolved = resolveClaim(frame.data, sigHash40);
  const input = concatBytes(resolved, parsed.proof);
  const base = { frameIndex, verifier, kind, claim: parsed, resolvedClaim: resolved };
  if (kind === 'secp256k1') {
    const r = secp256k1Verifier(input);
    return { ...base, checks: r.checks, status: r.ok ? 'holds' : 'fails', ...(r.recovered ? { recovered: r.recovered } : {}) };
  }
  if (kind === 'leansphincs') {
    const r = leansphincsShape(input);
    return { ...base, checks: r.checks, status: r.ok ? 'unverified' : 'fails' };
  }
  return { ...base, checks: [], status: 'contract' };
}

export function evaluateProofs(tx: FrameTx, sigHash40: Uint8Array | null): ProofVerdict[] {
  return tx.frames.flatMap((f, i) => (f.mode === MODE.PROOF ? [evaluateProofFrame(tx, f, i, sigHash40)] : []));
}

/**
 * What HASCLAIM(verifier, claim) would test: is there a proof frame with this
 * verifier whose resolved claim equals the given resolved claim?
 */
export function findClaim(verdicts: ProofVerdict[], verifier: Uint8Array, resolvedClaim: Uint8Array): ProofVerdict | null {
  return (
    verdicts.find((v) => v.resolvedClaim !== null && bytesEqual(v.verifier, verifier) && bytesEqual(v.resolvedClaim, resolvedClaim)) ?? null
  );
}

/**
 * `proves_key(tx, verifier, key)`: the proof frame, if any, that proves under
 * `verifier` a claim with `key` and the signature hash of 32 or 40 bytes as
 * its msg. This is the test the default code makes for an account's key.
 */
export function provesKey(verdicts: ProofVerdict[], verifier: Uint8Array, key: Uint8Array, sigHash40: Uint8Array): ProofVerdict | null {
  for (const m of [32, 40]) {
    const hit = findClaim(verdicts, verifier, concatBytes(new Uint8Array([key.length, m]), key, sigHash40.subarray(0, m)));
    if (hit) return hit;
  }
  return null;
}

/** `account_key(account)` for an account without code: SECP256K1_VERIFIER and its left-padded address. */
export function codelessAccountKey(account: Uint8Array): { verifier: Uint8Array; key: Uint8Array } {
  return { verifier: SECP256K1_VERIFIER, key: leftPad32(account) };
}
