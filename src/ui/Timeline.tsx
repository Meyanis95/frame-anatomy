/** The spine of the page: eight stages, one tick per step, and the transport controls. */
import { STAGES, type Step, type StepStatus } from './steps';

const TICK: Record<StepStatus, string> = {
  ok: 'bg-good',
  fail: 'bg-bad',
  warn: 'bg-warn',
  node: 'bg-state',
  info: 'bg-dim',
};

const WORST: StepStatus[] = ['fail', 'warn', 'ok', 'node', 'info'];
const DOT: Record<StepStatus, string> = { ok: 'text-good', fail: 'text-bad', warn: 'text-warn', node: 'text-dim', info: 'text-faint' };
const GLYPH: Record<StepStatus, string> = { ok: '✓', fail: '✗', warn: '!', node: '·', info: '·' };

export function stageStatus(steps: Step[]): StepStatus {
  return WORST.find((s) => steps.some((x) => x.status === s)) ?? 'info';
}

interface Props {
  steps: Step[];
  at: number;
  death: number | null;
  playing: boolean;
  onGo: (index: number) => void;
  onPlay: () => void;
}

export function Timeline({ steps, at, death, playing, onGo, onPlay }: Props) {
  const current = steps[at]!;
  const btn = 'px-3 py-1 rounded border border-edge text-dim hover:text-ink hover:border-accent disabled:opacity-30 disabled:hover:border-edge';
  return (
    <div className="mb-4">
      <div className="flex gap-1 items-stretch">
        {STAGES.map((stage, n) => {
          const mine = steps.map((s, i) => ({ s, i })).filter(({ s }) => s.stage === stage.id);
          const first = mine[0];
          if (!first) return null;
          const active = current.stage === stage.id;
          const status = stageStatus(mine.map(({ s }) => s));
          const unreached = death !== null && first.i > death;
          return (
            <div
              key={stage.id}
              className={`flex-1 min-w-0 rounded border px-2 pt-1 pb-[6px] ${active ? 'border-accent bg-hl/40' : 'border-edge bg-panel'} ${unreached ? 'opacity-40' : ''}`}
            >
              <button onClick={() => onGo(first.i)} className="w-full text-left flex items-baseline gap-1 min-w-0" title={stage.question}>
                <span className="text-faint">{n + 1}</span>
                <span className={`truncate ${active ? 'text-ink' : 'text-dim'}`}>{stage.label}</span>
                <span className={`ml-auto ${DOT[status]}`}>{GLYPH[status]}</span>
              </button>
              <div className="flex gap-[2px] mt-1">
                {mine.map(({ s, i }) => (
                  <button
                    key={s.id}
                    onClick={() => onGo(i)}
                    title={s.title}
                    aria-label={s.title}
                    className={`h-[6px] flex-1 rounded-sm ${TICK[s.status]} ${i === at ? 'opacity-100 ring-1 ring-ink' : i < at ? 'opacity-75' : 'opacity-35'} hover:opacity-100`}
                  />
                ))}
              </div>
            </div>
          );
        })}
      </div>
      <div className="flex items-center gap-2 mt-2">
        <button onClick={() => onGo(at - 1)} disabled={at === 0} className={btn} aria-label="previous step">
          ‹ back
        </button>
        <button onClick={() => onGo(at + 1)} disabled={at === steps.length - 1} className={`${btn} border-accent text-accent`} aria-label="next step">
          next ›
        </button>
        <button onClick={onPlay} className={btn}>
          {playing ? '❚❚ pause' : '▶ play'}
        </button>
        <span className="text-faint">
          {at + 1} / {steps.length}
        </span>
        {death !== null && at !== death && (
          <button onClick={() => onGo(death)} className="ml-auto px-3 py-1 rounded border border-bad/50 text-bad hover:bg-bad/10">
            jump to where it fails
          </button>
        )}
      </div>
    </div>
  );
}
