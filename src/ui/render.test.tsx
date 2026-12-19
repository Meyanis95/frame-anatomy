/** Render smoke test: every step of every gallery example renders to static HTML without throwing. */
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { hexToBytes } from '../core/bytes';
import { decodeFrameTx } from '../core/frametx';
import { evaluate } from '../core/rules';
import { Builder } from './Builder';
import { EXAMPLES } from './examples';
import { HexDump } from './HexDump';
import { ScanPanel } from './ScanPanel';
import { StepCard } from './StepCard';
import { buildWalk } from './steps';
import { Timeline } from './Timeline';

describe('every step renders for every example', () => {
  for (const ex of EXAMPLES) {
    it(ex.id, () => {
      const decoded = decodeFrameTx(hexToBytes(ex.hex));
      const noop = (): void => {};
      for (const params of [undefined, { maxVerifyGas: 100_000n, baseFeePerGas: 10n ** 9n, blobBaseFee: 1n }]) {
        const evaluation = evaluate(decoded.tx, params);
        const walk = buildWalk(decoded, evaluation);
        const html = [
          ...walk.steps.map((step, at) =>
            [
              renderToStaticMarkup(<StepCard walk={walk} at={at} decoded={decoded} evaluation={evaluation} hoverPath={null} onPath={noop} onGo={noop} />),
              renderToStaticMarkup(<HexDump bytes={decoded.raw} marks={step.marks} dim={step.dim} hover={null} onHover={noop} />),
            ].join(''),
          ),
          renderToStaticMarkup(<Timeline steps={walk.steps} at={0} death={walk.death} playing={false} onGo={noop} onPlay={noop} />),
          renderToStaticMarkup(<Builder tx={decoded.tx} onChange={noop} />),
          renderToStaticMarkup(<ScanPanel />),
        ].join('');
        expect(html).toContain('frame_tx_intrinsic_gas');
        expect(html).toContain('sig_hash');
        expect(html).toContain('tx_hash');
      }
    });
  }
});
