/** The walk: every rule lands on exactly one step, and broken examples stop where their rule lives. */
import { describe, expect, it } from 'vitest';
import { hexToBytes, bytesToHex } from '../core/bytes';
import { DEMO_SENDER, DEMO_SPONSOR, signDemo } from '../core/build';
import { decodeFrameTx } from '../core/frametx';
import { evaluate } from '../core/rules';
import { basicTransfer, EXAMPLES, withSponsor } from './examples';
import { buildWalk, resolveStep, simulateApprovals, STAGES } from './steps';

const walkOf = (hex: string) => {
  const decoded = decodeFrameTx(hexToBytes(hex));
  const evaluation = evaluate(decoded.tx);
  return { evaluation, walk: buildWalk(decoded, evaluation) };
};

describe('the walk', () => {
  for (const ex of EXAMPLES) {
    it(`${ex.id}: every rule is decided on exactly one step`, () => {
      const { evaluation, walk } = walkOf(ex.hex);
      const ids = walk.steps.map((s) => s.id);
      expect(new Set(ids).size).toBe(ids.length);
      const placed = walk.steps.flatMap((s) => s.rows.map((r) => r.id));
      expect([...placed].sort()).toEqual(evaluation.rows.map((r) => r.id).sort());
      // nothing is left over for the last step to sweep up
      expect(walk.steps.at(-1)!.rows).toEqual([]);
      // stages appear in order, each at least once
      const order = walk.steps.map((s) => STAGES.findIndex((g) => g.id === s.stage));
      expect([...order].sort((a, b) => a - b)).toEqual(order);
      expect(new Set(order).size).toBe(STAGES.length);
    });

    it(`${ex.id}: ${ex.brokenRule ? 'stops on the step of its broken rule' : 'reaches the end'}`, () => {
      const { evaluation, walk } = walkOf(ex.hex);
      if (!ex.brokenRule || !evaluation.invalid) {
        expect(walk.death).toBeNull();
        if (ex.brokenRule) {
          // a mempool-only failure: the walk goes through, the mempool step carries the warning
          const step = walk.steps.find((s) => s.rows.some((r) => r.id === ex.brokenRule))!;
          expect(step.id).toBe('verdict.mempool');
          expect(step.status).toBe('warn');
        }
        return;
      }
      const dead = walk.steps[walk.death!]!;
      expect(dead.status).toBe('fail');
      expect(dead.rows.filter((r) => r.status === 'fail').map((r) => r.id)).toContain(ex.brokenRule);
    });
  }

  it('a deep link to a missing step falls back to its stage, then to the start', () => {
    const { walk } = walkOf(EXAMPLES[0]!.hex);
    expect(walk.steps[resolveStep(walk.steps, 'frames.999')]!.id).toBe('frames.program');
    expect(resolveStep(walk.steps, 'nonsense')).toBe(0);
  });
});

describe('approval switches, best case', () => {
  it('self_verify flips both at once', () => {
    const t = signDemo(basicTransfer()).tx;
    const trace = simulateApprovals(t);
    const verify = t.frames.findIndex((f) => f.mode === 1);
    expect(trace[verify - 1]).toMatchObject({ senderApproved: false, payer: null });
    expect(trace[verify]).toMatchObject({ senderApproved: true, payer: bytesToHex(DEMO_SENDER) });
    expect(trace.every((a) => a.problem === null)).toBe(true);
  });

  it('a sponsor becomes payer one frame after the sender approves execution', () => {
    const t = signDemo(withSponsor()).tx;
    const trace = simulateApprovals(t);
    const first = trace.findIndex((a) => a.senderApproved);
    expect(trace[first]).toMatchObject({ senderApproved: true, payer: null });
    expect(trace[first + 1]).toMatchObject({ payer: bytesToHex(DEMO_SPONSOR) });
  });

  it('payment before execution approval leaves payer unset', () => {
    const ex = EXAMPLES.find((e) => e.id === 'x-no-payer')!;
    const trace = simulateApprovals(decodeFrameTx(hexToBytes(ex.hex)).tx);
    expect(trace.at(-1)!.payer).toBeNull();
  });
});
