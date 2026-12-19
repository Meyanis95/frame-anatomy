/**
 * The gallery is also the regression suite: every healthy example passes every
 * rule we can judge, every broken one fails exactly the rule it names, and the
 * byte counts the EIP works out in §Data Efficiency come out of our codec.
 */
import { describe, expect, it } from 'vitest';
import { hexToBytes } from '../core/bytes';
import { signDemo } from '../core/build';
import { decodeFrameTx, rawFrameTx } from '../core/frametx';
import { gasBreakdown } from '../core/gas';
import { evaluate } from '../core/rules';
import { basicTransfer, EXAMPLES, withDeploy, withSponsor } from './examples';

describe('EIP-8141 §Data Efficiency byte counts', () => {
  it('basic ETH transfer is 258 bytes', () => {
    const t = signDemo(basicTransfer()).tx;
    expect(rawFrameTx(t).length).toBe(258);
    // "The three encoded frames above occupy 164, 11 and 36 bytes."
    expect(gasBreakdown(t).frames.map((f) => f.encodedBytes)).toEqual([164, 11, 36]);
  });
  it('creating the recipient (183,600 state gas) makes it 262 bytes', () => {
    const t = basicTransfer();
    t.frames[2] = { ...t.frames[2]!, limits: { execution: 10_000n, state: 183_600n } };
    expect(rawFrameTx(t).length).toBe(262);
  });
  it('with a deployment frame: 397 bytes, 395 at nonce zero', () => {
    const t = withDeploy();
    expect(gasBreakdown(t).frames[1]!.encodedBytes).toBe(137);
    expect(rawFrameTx(t).length).toBe(397);
    expect(rawFrameTx({ ...t, nonce: 0n }).length).toBe(395);
  });
  it('with a sponsor: 426 bytes', () => {
    const t = withSponsor();
    expect(gasBreakdown(t).frames.slice(2, 6).map((f) => f.encodedBytes)).toEqual([32, 102, 36, 32]);
    expect(rawFrameTx(t).length).toBe(426);
  });
});

describe('example gallery', () => {
  it('ids are unique', () => expect(new Set(EXAMPLES.map((e) => e.id)).size).toBe(EXAMPLES.length));

  for (const ex of EXAMPLES) {
    it(ex.id, () => {
      const raw = hexToBytes(ex.hex);
      const { tx } = decodeFrameTx(raw);
      expect(rawFrameTx(tx)).toEqual(raw);
      const ev = evaluate(tx);
      // a consensus failure usually also breaks the mempool shape; only the named rule is asserted there
      const failing = ev.rows
        .filter((r) => r.status === 'fail' && (!ex.brokenRule || r.group !== 'mempool' || r.id === ex.brokenRule))
        .map((r) => r.id);
      if (ex.brokenRule) {
        expect(failing).toEqual([ex.brokenRule]);
      } else if (ex.privateOnly) {
        expect(ev.invalid).toBe(false);
        expect(ev.mempoolIneligible).toBe(true);
      } else {
        expect(failing).toEqual([]);
      }
    });
  }
});
