/**
 * The trust anchor: the hash vectors EIP-8141 itself ships
 * (assets/eip-8141/transaction-hash-vectors.json at the pinned commit).
 * If the codec, the elision or either hash is off by one byte, these fail.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { bytesToHex, hexToBytes } from './bytes';
import { decodeFrameTx, rawFrameTx } from './frametx';
import { computeHashes, sigHashPreimage } from './hashes';

interface Vector {
  name: string;
  rawTransaction: string;
  sigHash: string;
  wideSigHash: string;
  proofDigests: string[];
  witnessHash: string;
  txHash: string;
  partial?: { signingPreimage: string };
}

const vectors = JSON.parse(readFileSync(new URL('../../fixtures/transaction-hash-vectors.json', import.meta.url), 'utf8')) as Vector[];

describe('EIP-8141 transaction hash vectors', () => {
  it('there are vectors', () => expect(vectors.length).toBeGreaterThan(0));

  for (const v of vectors) {
    describe(v.name, () => {
      const raw = hexToBytes(v.rawTransaction);
      const { tx } = decodeFrameTx(raw);

      it('decode -> encode is byte-identical', () => {
        expect(bytesToHex(rawFrameTx(tx))).toBe(v.rawTransaction);
      });

      it('hashes match', () => {
        const h = computeHashes(tx);
        if ('error' in h) throw new Error(h.error);
        expect(bytesToHex(h.sigHash)).toBe(v.sigHash);
        expect(bytesToHex(h.sigHash40)).toBe(v.wideSigHash);
        expect(h.proofDigests.map((d) => bytesToHex(d))).toEqual(v.proofDigests);
        expect(bytesToHex(h.witnessHash)).toBe(v.witnessHash);
        expect(bytesToHex(h.txHash)).toBe(v.txHash);
      });

      if (v.partial?.signingPreimage) {
        it('signing preimage matches', () => {
          expect(bytesToHex(sigHashPreimage(tx))).toBe(v.partial!.signingPreimage);
        });
      }
    });
  }
});
