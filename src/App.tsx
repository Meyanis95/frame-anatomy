import { useCallback, useEffect, useMemo, useState } from 'react';
import { bytesToHex } from './core/bytes';
import { findNode, rawFrameTx, type FrameTx } from './core/frametx';
import type { EvalParams } from './core/rules';
import { CONSTANTS, SPEC_PIN } from './core/specs';
import { Builder } from './ui/Builder';
import { EXAMPLES } from './ui/examples';
import { HexDump } from './ui/HexDump';
import { isParsed, nodeAtOffset, parseAmount, parseInput, pathAtOffset } from './ui/model';
import { Verdict } from './ui/RuleChecklist';
import { ScanPanel } from './ui/ScanPanel';
import { StepCard } from './ui/StepCard';
import { buildWalk, resolveStep, type Mark } from './ui/steps';
import { Timeline } from './ui/Timeline';

const PLAY_MS = 4000;
const REPO_URL = 'https://github.com/Meyanis95/frame-anatomy';
const AUTHOR = 'Yanis Meziane';
type Drawer = 'edit' | 'scan' | null;

/** shareable deep links: #example=<id>&step=<step id> */
function fromHash(): { example: string; step: string } {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const example = EXAMPLES.find((e) => e.id === params.get('example'))?.id ?? EXAMPLES[0]!.id;
  return { example, step: params.get('step') ?? 'bytes.type' };
}

function setHashParam(key: string, value: string): void {
  const params = new URLSearchParams(window.location.hash.slice(1));
  params.set(key, value);
  window.history.replaceState(null, '', `#${params.toString()}`);
}

function Param({ label, value, onChange, placeholder, hint }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; hint?: string }) {
  return (
    <label className="inline-flex items-center gap-2 text-dim mr-4" title={hint}>
      {label}
      <input
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="bg-panel2 border border-edge rounded px-2 py-1 w-36 text-ink tabular-nums placeholder:text-faint"
      />
    </label>
  );
}

const NO_MARKS: Mark[] = [];

export default function App() {
  const initial = useMemo(fromHash, []);
  const [exampleId, setExampleId] = useState<string>(initial.example);
  const [hex, setHex] = useState<string>(EXAMPLES.find((e) => e.id === initial.example)!.hex);
  const [maxVerifyGasStr, setMaxVerifyGasStr] = useState<string>(CONSTANTS.MAX_VERIFY_GAS.toString());
  const [baseFeeStr, setBaseFeeStr] = useState('');
  const [blobBaseFeeStr, setBlobBaseFeeStr] = useState('');
  const [stepId, setStepId] = useState<string>(initial.step);
  const [playing, setPlaying] = useState(false);
  const [drawer, setDrawer] = useState<Drawer>(null);
  const [hoverPath, setHoverPath] = useState<string | null>(null);

  const params = useMemo(
    (): EvalParams => ({
      maxVerifyGas: parseAmount(maxVerifyGasStr) ?? CONSTANTS.MAX_VERIFY_GAS,
      baseFeePerGas: parseAmount(baseFeeStr),
      blobBaseFee: parseAmount(blobBaseFeeStr),
    }),
    [maxVerifyGasStr, baseFeeStr, blobBaseFeeStr],
  );

  const parsed = useMemo(() => parseInput(hex, params), [hex, params]);
  const ok = isParsed(parsed);
  const walk = useMemo(() => (isParsed(parsed) ? buildWalk(parsed.decoded, parsed.evaluation) : null), [parsed]);
  const at = walk ? resolveStep(walk.steps, stepId) : 0;
  const step = walk?.steps[at] ?? null;
  const example = EXAMPLES.find((e) => e.id === exampleId && e.hex === hex.trim().replace(/^0x/i, ''));

  const go = useCallback(
    (index: number): void => {
      if (!walk) return;
      const next = walk.steps[Math.max(0, Math.min(walk.steps.length - 1, index))]!;
      setStepId(next.id);
      setHoverPath(null);
      setHashParam('step', next.id);
    },
    [walk],
  );

  const togglePlay = useCallback((): void => {
    if (!walk) return;
    if (!playing && at === walk.steps.length - 1) go(0);
    setPlaying((p) => !p);
  }, [walk, playing, at, go]);

  // autoplay: one step at a time, stopping at the end or where a node would stop
  useEffect(() => {
    if (!playing || !walk) return;
    if (at === walk.steps.length - 1 || at === walk.death) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => go(at + 1), PLAY_MS);
    return () => window.clearTimeout(timer);
  }, [playing, walk, at, go]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === 'ArrowRight') go(at + 1);
      else if (e.key === 'ArrowLeft') go(at - 1);
      else if (e.key === ' ') {
        e.preventDefault();
        togglePlay();
      } else return;
      if (e.key !== ' ') setPlaying(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [at, go, togglePlay]);

  const loadExample = (id: string): void => {
    const ex = EXAMPLES.find((e) => e.id === id);
    if (!ex) return;
    setExampleId(id);
    setHex(ex.hex);
    setStepId('bytes.type');
    setHoverPath(null);
    setPlaying(false);
    setHashParam('example', id);
    setHashParam('step', 'bytes.type');
  };

  const onBuilderChange = (tx: FrameTx): void => setHex(bytesToHex(rawFrameTx(tx), false));

  const tree = ok ? parsed.decoded.tree : null;
  const onHexHover = useCallback(
    (offset: number | null): void => setHoverPath(tree && offset !== null ? (nodeAtOffset(tree, offset)?.path ?? null) : null),
    [tree],
  );
  const hoverNode = tree && hoverPath ? findNode(tree, hoverPath) : null;
  const breadcrumb =
    tree && hoverNode
      ? pathAtOffset(tree, hoverNode.span.start)
          .filter((n) => n.span.end >= hoverNode.span.end)
          .map((n) => n.label)
          .join(' › ')
      : null;

  const legend = step ? [...new Map(step.marks.filter((m) => m.label).map((m) => [`${m.tone}|${m.label}`, m])).values()] : [];
  const toggle = (d: Drawer): void => setDrawer(drawer === d ? null : d);
  const tabBtn = (d: Drawer, label: string) => (
    <button onClick={() => toggle(d)} className={`px-2 py-1 rounded border ${drawer === d ? 'border-accent text-accent' : 'border-edge text-dim hover:text-ink'}`}>
      {label}
    </button>
  );

  return (
    <div className="min-h-screen max-w-[100rem] mx-auto px-4 pt-4 flex flex-col">
      <header className="mb-3 flex items-center gap-x-4 gap-y-2 flex-wrap">
        <h1 className="text-lg text-ink">
          frame<span className="text-accent">anatomy</span>
        </h1>
        <span className="ml-auto flex items-center gap-2 flex-wrap">
          <select value={example ? exampleId : ''} onChange={(e) => loadExample(e.target.value)} className="bg-panel2 border border-edge rounded px-2 py-1 text-ink max-w-[26rem]">
            {!example && <option value="">your own bytes</option>}
            <optgroup label="valid">
              {EXAMPLES.filter((e) => !e.broken).map((ex) => (
                <option key={ex.id} value={ex.id}>
                  {ex.title}
                </option>
              ))}
            </optgroup>
            <optgroup label="broken on purpose: step until a node stops">
              {EXAMPLES.filter((e) => e.broken).map((ex) => (
                <option key={ex.id} value={ex.id}>
                  ✗ {ex.title}
                </option>
              ))}
            </optgroup>
          </select>
          {tabBtn('edit', 'edit the transaction')}
          {tabBtn('scan', 'bytecode scan')}
        </span>
      </header>

      {(drawer === 'edit' || !ok) && (
        <section className="border border-edge rounded bg-panel p-3 mb-4">
          <div className="text-faint uppercase tracking-wider text-[11px] mb-1">raw transaction · paste your own, or change fields below</div>
          <textarea
            value={hex}
            onChange={(e) => setHex(e.target.value)}
            spellCheck={false}
            rows={3}
            placeholder="paste a raw type-0x06 transaction (hex, with or without 0x)"
            className="w-full bg-panel2 border border-edge rounded p-2 text-dim break-all focus:border-accent outline-none"
          />
          {ok && (
            <div className="mt-3">
              <Builder tx={parsed.decoded.tx} onChange={onBuilderChange} />
            </div>
          )}
        </section>
      )}
      {drawer === 'scan' && (
        <section className="border border-edge rounded bg-panel p-3 mb-4">
          <ScanPanel />
        </section>
      )}

      {!ok || !walk || !step ? (
        <section className="border border-bad/40 bg-bad/5 rounded p-3">
          <div className="text-bad">does not decode: {!ok ? parsed.message : ''}</div>
          <div className="text-dim mt-1">
            {!ok && parsed.rlpOk
              ? 'The payload after 0x06 is valid RLP, so the problem is its shape. Expected [chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes] with frames of [mode, flags, target, [execution, state], value, data] and fees of [max_fee, max_priority_fee_per_gas]. Transactions built for earlier drafts (a signatures list, three fee fields) no longer decode.'
              : 'Expected the hex of 0x06 followed by one canonical RLP list.'}
          </div>
        </section>
      ) : (
        <>
          <Timeline
            steps={walk.steps}
            at={at}
            death={walk.death}
            playing={playing}
            onGo={(i) => {
              setPlaying(false);
              go(i);
            }}
            onPlay={togglePlay}
          />
          <div className="grid grid-cols-1 lg:grid-cols-[31rem_minmax(0,1fr)] gap-4 items-start">
            <section className="border border-edge rounded bg-panel p-3 min-w-0 lg:sticky lg:top-3">
              <div className="flex items-baseline gap-3 mb-2">
                <span className="text-faint uppercase tracking-wider text-[11px]">the bytes · {parsed.decoded.raw.length}</span>
                <span className="ml-auto text-right">
                  <Verdict evaluation={parsed.evaluation} />
                </span>
              </div>
              <div className="flex gap-x-3 gap-y-1 flex-wrap min-h-5 mb-1">
                {legend.map((m) => (
                  <span key={`${m.tone}|${m.label}`} className={`hx t-${m.tone} rounded-sm`} style={{ cursor: 'default', textDecoration: 'none', opacity: 1 }}>
                    {m.label}
                  </span>
                ))}
                {legend.length === 0 && <span className="text-faint">hover a byte to see its field</span>}
              </div>
              <HexDump bytes={parsed.decoded.raw} marks={step.marks.length > 0 ? step.marks : NO_MARKS} dim={step.dim} hover={hoverNode?.span ?? null} onHover={onHexHover} />
              <div className="border-t border-edge mt-2 pt-2 h-10 overflow-hidden">
                <div className="text-accent truncate">{breadcrumb ?? ' '}</div>
                <div className="text-dim truncate">
                  {hoverNode?.value ?? ''}
                  {hoverNode?.note && <span className="text-faint"> — {hoverNode.note}</span>}
                </div>
              </div>
            </section>

            <StepCard
              walk={walk}
              at={at}
              decoded={parsed.decoded}
              evaluation={parsed.evaluation}
              hoverPath={hoverPath}
              onPath={setHoverPath}
              onGo={(i) => {
                setPlaying(false);
                go(i);
              }}
              feeControls={
                <>
                  <Param label="base fee" value={baseFeeStr} onChange={setBaseFeeStr} placeholder="wei per gas" hint="the including block's base_fee_per_gas" />
                  <Param label="blob base fee" value={blobBaseFeeStr} onChange={setBlobBaseFeeStr} placeholder="wei" hint="the including block's blob base fee" />
                </>
              }
              mempoolControls={
                <Param label="MAX_VERIFY_GAS" value={maxVerifyGasStr} onChange={setMaxVerifyGasStr} hint="mempool policy, not consensus: a node may run a different budget" />
              }
            />
          </div>
        </>
      )}

      <footer className="mt-auto pt-8">
        <div className="py-3 border-t border-edge flex items-center gap-4 text-dim">
        <a href={REPO_URL} target="_blank" rel="noreferrer" aria-label="source on GitHub" className="hover:text-ink">
          <svg viewBox="0 0 16 16" width="18" height="18" fill="currentColor" aria-hidden="true">
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
          </svg>
        </a>
        <span>{AUTHOR}</span>
        <a href={SPEC_PIN.url} target="_blank" rel="noreferrer" className="ml-auto hover:text-ink underline">
          {SPEC_PIN.eip} @ {SPEC_PIN.short}
        </a>
        </div>
      </footer>
    </div>
  );
}
