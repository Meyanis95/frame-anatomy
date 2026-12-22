/**
 * The trust anchor: the vectors EIP-8141 itself ships
 * (assets/eip-8141/ at the pinned commit). If the codec, the elision or a hash
 * is off by one byte, these fail.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { bytesToHex, hexToBytes } from './bytes';
import { decodeFrameTx, rawFrameTx, resolveClaim } from './frametx';
import { computeHashes, elide, keccak256 } from './hashes';
import { evaluate } from './rules';
import { MODE } from './specs';

interface Vector {
  name: string;
  rawTransaction: string;
  signingPreimage?: string;
  sigHash?: string;
  wideSigHash?: string;
  txHash?: string;
  payloadHash?: string;
  proofs?: { elidedData: string }[];
  resolvedClaims?: string[];
  /** false: an input to hashing, or an invalid transaction, never a valid one */
  validTransaction?: boolean;
}

const load = (file: string): unknown => JSON.parse(readFileSync(new URL(`../../fixtures/${file}`, import.meta.url), 'utf8'));
const vectors = load('transaction-hash-vectors.json') as Vector[];
const byName = (name: string): Vector => vectors.find((v) => v.name === name)!;

function checkVector(v: Vector): void {
  const raw = hexToBytes(v.rawTransaction);
  const { tx } = decodeFrameTx(raw);

  it('decode -> encode is byte-identical', () => {
    expect(bytesToHex(rawFrameTx(tx))).toBe(v.rawTransaction);
  });

  if (v.sigHash)
    it('signing preimage, both signature hashes and the transaction hash match', () => {
      const h = computeHashes(tx);
      if ('error' in h) throw new Error(h.error);
      expect(bytesToHex(h.preimage)).toBe(v.signingPreimage);
      expect(bytesToHex(h.sigHash)).toBe(v.sigHash);
      expect(bytesToHex(h.sigHash40)).toBe(v.wideSigHash);
      expect(bytesToHex(h.txHash)).toBe(v.txHash);
      expect(v.txHash).toBe(v.sigHash);
    });

  if (v.payloadHash)
    it('payload hash is keccak256 of the typed transaction', () => {
      expect(bytesToHex(keccak256(raw))).toBe(v.payloadHash);
    });

  if (v.proofs)
    it('each proof frame elides to claim || uint32be(len(proof))', () => {
      const elided = tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => bytesToHex(elide(f).data));
      expect(elided).toEqual(v.proofs!.map((p) => p.elidedData));
    });

  if (v.resolvedClaims)
    it('resolved claims match', () => {
      const h = computeHashes(tx);
      if ('error' in h) throw new Error(h.error);
      const got = tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => bytesToHex(resolveClaim(f.data, h.sigHash40)));
      expect(got).toEqual(v.resolvedClaims);
    });

  if (v.validTransaction === false)
    it('is rejected as a transaction', () => {
      expect(evaluate(tx).invalid).toBe(true);
    });
}

describe('EIP-8141 transaction hash vectors', () => {
  it('there are vectors', () => expect(vectors.length).toBeGreaterThan(0));
  for (const v of vectors) describe(v.name, () => checkVector(v));

  it('replacing a proof keeps the transaction hash and changes the payload hash', () => {
    const mixed = byName('mixed');
    for (const name of ['replace-sighash-proof', 'replace-explicit-proof']) {
      expect(byName(name).txHash).toBe(mixed.txHash);
      expect(byName(name).payloadHash).not.toBe(mixed.payloadHash);
    }
  });
  it('an already elided frame is hashed unchanged', () => {
    const mixed = byName('mixed');
    expect(byName('mixed-stripped').signingPreimage).toBe(mixed.signingPreimage);
    expect(byName('mixed-stripped').txHash).toBe(mixed.txHash);
    // the fully elided input is its own preimage
    const h = computeHashes(decodeFrameTx(hexToBytes(mixed.signingPreimage!)).tx);
    if ('error' in h) throw new Error(h.error);
    expect(bytesToHex(h.sigHash)).toBe(mixed.sigHash);
  });
});

describe('EIP-8141 mixed signature vector', () => {
  const v = load('mixed-signatures.json') as Vector;
  checkVector(v);
  const { tx } = decodeFrameTx(hexToBytes(v.rawTransaction));
  const ev = evaluate(tx);

  it('the secp256k1 proof holds; the leanSPHINCS proof has the right shape', () => {
    expect(ev.proofs.map((p) => [p.kind, p.status])).toEqual([
      ['secp256k1', 'holds'],
      ['leansphincs', 'unverified'],
    ]);
    expect(ev.rows.filter((r) => r.status === 'fail')).toEqual([]);
  });
  it('the validation prefix budgets 3,100 + 23,600 + 60,000 execution gas', () => {
    expect(ev.prefix).not.toBeNull();
    expect(tx.frames.slice(0, ev.prefix!.endIndex + 1).map((f) => f.limits.execution)).toEqual([3_100n, 23_600n, 60_000n]);
  });
});
