/**
 * One step of the walk: the question its stage answers, what happens in plain
 * words, a picture of it, and the rules decided there.
 */
import type { ReactNode } from 'react';
import { bytesToHex } from '../core/bytes';
import { findNode, type DecodedFrameTx } from '../core/frametx';
import { frameSpecies, isAtomic, isExpiryFrame, scopeOf, type Evaluation } from '../core/rules';
import { MODE, MODE_NAMES, SCOPE_NAMES, SPEC_PIN, specUrl } from '../core/specs';
import type { ProofVerdict } from '../core/verifiers';
import { FieldTree } from './FieldTree';
import { FeeBudgetView, GasMath, MempoolBudgets } from './GasWorksheet';
import { fmt } from './model';
import { RuleChecklist, RuleRows, Verdict } from './RuleChecklist';
import { rowPath, STAGES, type Step, type StepStatus, type Walk } from './steps';
import { stageStatus } from './Timeline';

export interface StepCardProps {
  walk: Walk;
  at: number;
  decoded: DecodedFrameTx;
  evaluation: Evaluation;
  hoverPath: string | null;
  onPath: (path: string | null) => void;
  onGo: (index: number) => void;
  /** inputs for the block's base fees, shown on the fee step */
  feeControls?: ReactNode;
  /** input for the node's MAX_VERIFY_GAS, shown on the mempool step */
  mempoolControls?: ReactNode;
}

type ViewProps = StepCardProps & { step: Step };

const Heading = ({ children }: { children: ReactNode }) => <div className="text-faint uppercase tracking-wider text-[11px] mb-1 mt-4 first:mt-0">{children}</div>;
const short = (hex: string): string => (hex.length > 14 ? `${hex.slice(0, 8)}…${hex.slice(-4)}` : hex);
const frameColor = (i: number): string => `var(--f${i % 6})`;

function Hash({ label, value, note }: { label: string; value: ReactNode; note?: string }) {
  return (
    <div className="py-[3px]">
      <div className="text-dim">
        {label}
        {note && <span className="text-faint"> · {note}</span>}
      </div>
      <div className="text-accent break-all">{value}</div>
    </div>
  );
}

// ---------- 1. bytes ----------

function FieldsView({ step, decoded, hoverPath, onPath }: ViewProps) {
  if (step.view.kind !== 'fields') return null;
  const nodes = step.view.paths.flatMap((p) => findNode(decoded.tree, p) ?? []);
  return (
    <div>
      <Heading>decoded · hover a field to find its bytes</Heading>
      <div className="max-h-[26rem] overflow-auto">
        {nodes.map((n) => (
          <FieldTree key={n.path} node={n} highlightPath={hoverPath} onHover={(_, path) => onPath(path)} />
        ))}
      </div>
    </div>
  );
}

// ---------- 3. signature hash ----------

function Box({ children, cls, style }: { children: ReactNode; cls?: string; style?: React.CSSProperties }) {
  return (
    <span className={`inline-block rounded px-2 py-[2px] border border-edge ${cls ?? ''}`} style={style}>
      {children}
    </span>
  );
}

function ElisionView({ decoded, evaluation, onPath }: ViewProps) {
  const h = evaluation.hashes;
  if ('error' in h) return null;
  const raw = decoded.raw.length;
  return (
    <div>
      {evaluation.proofs.length > 0 && <Heading>what happens to each proof frame's data</Heading>}
      {evaluation.proofs.map((p) => {
        if (!p.claim) return null;
        const data = `tx.frames[${p.frameIndex}].data`;
        const claimLen = 2 + p.claim.k + p.claim.m;
        return (
          <div key={p.frameIndex} className="mb-3" onMouseLeave={() => onPath(null)}>
            <div className="flex items-center gap-1 flex-wrap">
              <span className="w-16 shrink-0" style={{ color: frameColor(p.frameIndex) }}>
                frame {p.frameIndex}
              </span>
              <span className="text-faint w-14 shrink-0">in tx</span>
              <span onMouseEnter={() => onPath(`${data}.k`)}>
                <Box>k</Box>
              </span>
              <span onMouseEnter={() => onPath(`${data}.m`)}>
                <Box>m</Box>
              </span>
              <span onMouseEnter={() => onPath(`${data}.key`)}>
                <Box>key · {p.claim.k}B</Box>
              </span>
              <span onMouseEnter={() => onPath(`${data}.msg`)}>
                <Box>msg · {p.claim.m}B</Box>
              </span>
              <span onMouseEnter={() => onPath(`${data}.proof`)}>
                <Box cls="text-bad line-through border-bad/40">proof · {p.claim.proof.length}B</Box>
              </span>
            </div>
            <div className="flex items-center gap-1 flex-wrap mt-1">
              <span className="w-16 shrink-0" />
              <span className="text-faint w-14 shrink-0">signed</span>
              <Box cls="text-ink border-accent/50">claim · {claimLen}B</Box>
              <Box cls="text-accent border-accent/50">uint32 {p.claim.proof.length} · 4B</Box>
              <span className="text-faint">the proof became its length, and flags gains ELIDED_FLAG (0x40)</span>
            </div>
          </div>
        );
      })}
      <Heading>sizes</Heading>
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <span className="w-36 shrink-0 text-dim">raw transaction</span>
          <div className="h-3 rounded bg-dim" style={{ width: '60%' }} />
          <span className="tabular-nums text-ink">{raw} B</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="w-36 shrink-0 text-dim">signing preimage</span>
          <div className="h-3 rounded bg-accent" style={{ width: `${(60 * h.preimage.length) / raw}%` }} />
          <span className="tabular-nums text-ink">{h.preimage.length} B</span>
        </div>
      </div>
    </div>
  );
}

function SigHashView({ evaluation }: ViewProps) {
  const h = evaluation.hashes;
  if ('error' in h) return null;
  const wide = bytesToHex(h.sigHash40);
  return (
    <div>
      <div className="flex items-center gap-2 flex-wrap text-dim mb-3">
        <Box>0x06</Box>
        <span>||</span>
        <Box>rlp(transaction with proofs cut) · {h.preimage.length - 1}B</Box>
        <span className="text-faint">→ shake256(·, 40) →</span>
      </div>
      <div className="break-all text-[15px] leading-7">
        <span className="text-accent bg-hl/60 rounded-l px-1">{wide.slice(0, 66)}</span>
        <span className="text-[var(--f1)] bg-panel2 rounded-r px-1">{wide.slice(66)}</span>
      </div>
      <div className="flex gap-4 flex-wrap mt-1 text-dim">
        <span>
          <span className="text-accent">■</span> sig_hash · 32 bytes · what secp256k1 signs, and the transaction hash
        </span>
        <span>
          <span className="text-[var(--f1)]">■</span> 8 more bytes · sig_hash_40 is all 40 · what leanSPHINCS signs
        </span>
      </div>
    </div>
  );
}

// ---------- 4. proofs ----------

const PROOF_STATUS: Record<ProofVerdict['status'], { text: string; cls: string }> = {
  holds: { text: 'holds', cls: 'text-good' },
  fails: { text: 'does not hold', cls: 'text-bad' },
  unverified: { text: 'shape ok, signature not verified here', cls: 'text-warn' },
  contract: { text: 'contract verifier: a node must run it', cls: 'text-dim' },
};
const KIND_NAME = { secp256k1: 'SECP256K1_VERIFIER', leansphincs: 'LEANSPHINCS_VERIFIER', contract: 'contract verifier' } as const;

function ClaimsView({ walk, evaluation, onGo, onPath }: ViewProps) {
  if (evaluation.proofs.length === 0) return null;
  return (
    <div onMouseLeave={() => onPath(null)}>
      <Heading>the claims · click one to check it</Heading>
      {evaluation.proofs.map((p) => {
        const status = PROOF_STATUS[p.status];
        const target = walk.steps.findIndex((s) => s.id === `proofs.${p.frameIndex}`);
        return (
          <button
            key={p.frameIndex}
            onClick={() => onGo(target)}
            onMouseEnter={() => onPath(`tx.frames[${p.frameIndex}]`)}
            className="w-full text-left flex items-baseline gap-2 flex-wrap border border-edge rounded px-2 py-1 mb-1 hover:border-accent/60"
          >
            <span style={{ color: frameColor(p.frameIndex) }}>frame {p.frameIndex}</span>
            <span className="text-ink">{KIND_NAME[p.kind]}</span>
            {p.claim && <span className="text-dim">key {short(bytesToHex(p.claim.key))}</span>}
            <span className={`ml-auto ${status.cls}`}>{status.text}</span>
          </button>
        );
      })}
    </div>
  );
}

function ProofView({ step, evaluation, onPath }: ViewProps) {
  if (step.view.kind !== 'proof') return null;
  const p = evaluation.proofs[step.view.proofIndex];
  if (!p) return null;
  const h = evaluation.hashes;
  const data = `tx.frames[${p.frameIndex}].data`;
  const status = PROOF_STATUS[p.status];
  const line = 'grid grid-cols-[7rem_1fr] gap-2 py-1 border-b border-edge/50 cursor-crosshair hover:bg-panel2';
  return (
    <div onMouseLeave={() => onPath(null)}>
      <div className={line} onMouseEnter={() => onPath(`tx.frames[${p.frameIndex}].target`)}>
        <span className="text-accent">verifier</span>
        <span className="break-all">
          <span className="text-ink">{KIND_NAME[p.kind]}</span> <span className="text-faint">{bytesToHex(p.verifier)}</span>
        </span>
      </div>
      {p.claim ? (
        <>
          <div className={line} onMouseEnter={() => onPath(`${data}.key`)}>
            <span style={{ color: 'var(--t-key)' }}>key · {p.claim.k}B</span>
            <span className="break-all text-ink">
              {bytesToHex(p.claim.key)} <span className="text-faint">who authorizes</span>
            </span>
          </div>
          <div className={line} onMouseEnter={() => onPath(`${data}.msg`)}>
            <span style={{ color: 'var(--t-msg)' }}>msg · {p.claim.m}B</span>
            <span className="break-all">
              {p.claim.msgIsSigHash && !('error' in h) ? (
                <>
                  <span className="text-dim">all zeros, which stands for the signature hash: </span>
                  <span className="text-ink">{bytesToHex(p.claim.m === 40 ? h.sigHash40 : h.sigHash)}</span>
                </>
              ) : (
                <>
                  <span className="text-ink">{bytesToHex(p.claim.msg)}</span>{' '}
                  <span className="text-warn">a literal message: this proof says nothing about this transaction</span>
                </>
              )}
            </span>
          </div>
          <div className={line} onMouseEnter={() => onPath(`${data}.proof`)}>
            <span style={{ color: 'var(--t-proof)' }}>proof · {p.claim.proof.length}B</span>
            <span className="text-dim">not signed, not visible to other frames, priced by length alone: 16 gas per byte</span>
          </div>
        </>
      ) : (
        <div className="text-bad py-1">{p.claimError}</div>
      )}
      {p.checks.length > 0 && <Heading>what the verifier does</Heading>}
      {p.checks.map((c, j) => (
        <div key={j} className={c.ok ? 'text-good' : 'text-bad'}>
          {c.ok ? '✓' : '✗'} {c.label}
          {c.detail && <span className="text-faint"> · {c.detail}</span>}
        </div>
      ))}
      <div className={`mt-3 text-[15px] ${status.cls}`}>The claim {status.text}.</div>
    </div>
  );
}

// ---------- 5. frames ----------

const CALLER: Record<number, string> = { 0: 'ENTRY_POINT', 1: 'ENTRY_POINT, as a STATICCALL', 2: 'tx.sender', 3: 'ENTRY_POINT, pure context' };

function Lamp({ label, on, value, hint }: { label: string; on: boolean; value: string; hint: string }) {
  return (
    <div className={`lamp flex-1 min-w-[14rem] rounded border px-3 py-2 ${on ? 'lamp-on border-good/60 bg-good/10' : 'border-edge bg-panel2'}`}>
      <div className="flex items-center gap-2">
        <span className={`lamp inline-block w-3 h-3 rounded-full ${on ? 'bg-good' : 'bg-faint'}`} />
        <span className="text-ink">{label}</span>
        <span className={`lamp ml-auto ${on ? 'text-good' : 'text-faint'}`}>{value}</span>
      </div>
      <div className="text-faint mt-1">{hint}</div>
    </div>
  );
}

function ProgramView({ step, walk, decoded, evaluation, onGo, onPath }: ViewProps) {
  if (step.view.kind !== 'program') return null;
  const { tx } = decoded;
  const { current, end } = step.view;
  const prefix = evaluation.prefix;
  const upTo = end ? tx.frames.length - 1 : (current ?? -1);
  const state = upTo >= 0 ? walk.approvals[upTo]! : { senderApproved: false, payer: null, events: [], problem: null };
  const now = current !== null ? walk.approvals[current]! : null;
  return (
    <div onMouseLeave={() => onPath(null)}>
      <div className="flex gap-2 flex-wrap mb-1">
        <Lamp label="sender_approved" on={state.senderApproved} value={state.senderApproved ? 'true' : 'false'} hint="SENDER frames may act as tx.sender" />
        <Lamp label="payer" on={state.payer !== null} value={state.payer ? short(state.payer) : 'not set'} hint="who is charged; must be set by the end" />
      </div>
      {now && (now.events.length > 0 || now.problem) && (
        <div className={`mb-3 rounded border px-3 py-2 ${now.problem ? 'border-bad/50 bg-bad/5 text-bad' : 'border-good/40 bg-good/5 text-good'}`}>
          {now.problem ?? `This frame ${now.events.join('; ')}.`}
        </div>
      )}
      <div className="space-y-1">
        {tx.frames.map((f, i) => {
          const isProof = f.mode === MODE.PROOF;
          const target = walk.steps.findIndex((s) => s.id === (isProof ? `proofs.${i}` : `frames.${i}`));
          const done = i <= upTo;
          const here = i === current;
          const inBatch = isAtomic(f) || (i > 0 && isAtomic(tx.frames[i - 1]!));
          const events = walk.approvals[i]!.events.filter((e) => e.startsWith('sets'));
          return (
            <div key={i}>
              {prefix && i === prefix.endIndex + 1 && (
                <div className="text-faint text-[11px] uppercase tracking-wider my-2 border-t border-dashed border-edge pt-2">
                  payer is set · the validation prefix ends · below is the execution body
                </div>
              )}
              <button
                onClick={() => target !== -1 && onGo(target)}
                onMouseEnter={() => onPath(`tx.frames[${i}]`)}
                className={`w-full text-left rounded px-2 py-1 border ${here ? 'bg-hl/60' : 'border-edge'} ${!done && !here ? 'opacity-45' : ''} ${inBatch ? 'border-l-2 border-l-warn' : ''} hover:opacity-100`}
                style={here ? { borderColor: frameColor(i) } : undefined}
              >
                <div className="flex items-baseline gap-2 flex-wrap">
                  <span className="w-5 shrink-0" style={{ color: frameColor(i) }}>
                    {i}
                  </span>
                  <span className="w-16 shrink-0 text-ink">{MODE_NAMES[f.mode] ?? `mode ${f.mode}`}</span>
                  <span className="text-dim">{frameSpecies(tx, f)}</span>
                  {isProof && <span className="text-faint">claim settled in stage 4</span>}
                  {inBatch && <span className="text-warn">{isAtomic(f) ? 'atomic batch' : 'atomic batch ends'}</span>}
                  {done && events.map((e) => (
                    <span key={e} className="text-good">
                      → {e.includes('payer') ? 'payer' : 'sender_approved'}
                    </span>
                  ))}
                  <span className="ml-auto text-faint tabular-nums shrink-0">
                    {fmt(f.limits.execution)} exec{f.limits.state > 0n && ` · ${fmt(f.limits.state)} state`}
                  </span>
                </div>
                {here && (
                  <div className="text-dim pl-7 break-all mt-1">
                    caller: <span className="text-ink">{CALLER[f.mode] ?? '?'}</span> → target:{' '}
                    <span className="text-ink">{f.target ? bytesToHex(f.target) : 'tx.sender'}</span>
                    {scopeOf(f) !== 0 && <span className="text-accent"> · may APPROVE {SCOPE_NAMES[scopeOf(f)]}</span>}
                    {f.value > 0n && ` · value ${fmt(f.value)} wei`}
                    {f.data.length > 0 && ` · ${f.data.length} bytes of data`}
                  </div>
                )}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ---------- 7. tx hash ----------

function TxHashView({ decoded, evaluation, onPath }: ViewProps) {
  const h = evaluation.hashes;
  if ('error' in h) return <div className="text-bad">no signature hash, so no transaction hash either: {h.error}</div>;
  const proofBytes = evaluation.proofs.reduce((n, p) => n + (p.claim?.proof.length ?? 0), 0);
  return (
    <div onMouseLeave={() => onPath(null)}>
      <div className="flex items-center gap-2 flex-wrap text-dim">
        <Box>signing preimage · {h.preimage.length}B</Box>
        <span className="text-faint">→ shake256(·, 40)[:32] →</span>
      </div>
      <div className="rounded border border-accent/50 bg-hl/40 px-3 py-2 mt-1">
        <div className="text-dim">
          tx_hash <span className="text-faint">· equal to sig_hash · JSON-RPC, receipts and logs use it</span>
        </div>
        <div className="text-accent break-all text-[15px]">{bytesToHex(h.txHash)}</div>
      </div>
      <div className="flex items-center gap-2 flex-wrap text-dim mt-4 cursor-crosshair" onMouseEnter={() => onPath('raw')}>
        <Box>0x06</Box>
        <span>||</span>
        <Box>payload, proofs included · {decoded.raw.length - 1}B</Box>
        <span className="text-faint">→ keccak256 →</span>
      </div>
      <div className="rounded border border-edge px-3 py-2 mt-1">
        <div className="text-dim">
          payload_hash <span className="text-faint">· peers announce, request and track the transaction by it</span>
        </div>
        <div className="text-ink break-all text-[15px]">{bytesToHex(h.payloadHash)}</div>
      </div>
      <div className="text-faint mt-3 max-w-[46rem]">
        {proofBytes > 0
          ? `Replace any of the ${proofBytes} proof bytes with another valid proof of the same length: tx_hash stays, payload_hash changes. One variant may carry an invalid proof, so a node never treats two payloads as the same on the strength of tx_hash alone.`
          : 'With no proof frame, nothing is elided: both hashes cover the same bytes, one with SHAKE256 and one with Keccak-256.'}
      </div>
    </div>
  );
}

// ---------- 8. verdict ----------

function MempoolView({ decoded, evaluation, mempoolControls, onPath }: ViewProps) {
  const prefix = evaluation.prefix;
  const { tx } = decoded;
  const slots = [
    { label: 'PROOF frames', blurb: 'any number, protocol verifiers only', on: prefix !== null && evaluation.proofs.every((p) => p.kind !== 'contract') },
    { label: 'expiry verifier', blurb: 'optional deadline', on: prefix !== null },
    { label: 'deploy frame', blurb: 'optional: the sender creates its own account', on: prefix !== null },
    { label: 'VERIFY · flags 0x3 · tx.sender', blurb: 'the sender approves execution and payment', on: prefix !== null },
  ];
  return (
    <div>
      <Heading>the one prefix a public mempool admits</Heading>
      <div className="flex items-stretch gap-1 flex-wrap">
        {slots.map((slot, n) => (
          <div key={slot.label} className="flex items-center gap-1">
            {n > 0 && <span className="text-faint">→</span>}
            <div className={`rounded border px-2 py-1 ${slot.on ? 'border-good/60 bg-good/10' : 'border-edge opacity-70'}`}>
              <div className={slot.on ? 'text-good' : 'text-dim'}>{slot.label}</div>
              <div className="text-faint">{slot.blurb}</div>
            </div>
          </div>
        ))}
      </div>
      <div className="text-faint mt-1">not admitted: any other deployment before approval, a separate payer, contract verifiers.</div>
      {!prefix && <div className="text-warn mt-2">{evaluation.prefixReason}.</div>}
      <Heading>this transaction</Heading>
      <div className="flex items-center gap-1 flex-wrap" onMouseLeave={() => onPath(null)}>
        {tx.frames.map((f, i) => (
          <span key={i} className="flex items-center gap-1">
            <span
              onMouseEnter={() => onPath(`tx.frames[${i}]`)}
              className="rounded border px-2 py-[2px] cursor-crosshair"
              style={{ borderColor: frameColor(i), color: frameColor(i), opacity: prefix && i > prefix.endIndex ? 0.5 : 1 }}
            >
              {i} {isExpiryFrame(f) ? 'expiry' : (MODE_NAMES[f.mode] ?? 'invalid')}
              {f.mode === MODE.VERIFY && !isExpiryFrame(f) ? ` 0x${f.flags.toString(16)}` : ''}
            </span>
            {prefix && i === prefix.endIndex && <span className="text-good px-1">◂ prefix ends · payer set</span>}
          </span>
        ))}
      </div>
      <Heading>budgets for the free simulation</Heading>
      {mempoolControls && <div className="mb-1">{mempoolControls}</div>}
      <MempoolBudgets tx={tx} evaluation={evaluation} />
    </div>
  );
}

const STATUS_WORD: Record<StepStatus, { text: string; cls: string }> = {
  ok: { text: 'passes', cls: 'text-good' },
  fail: { text: 'FAILS', cls: 'text-bad' },
  warn: { text: 'see note', cls: 'text-warn' },
  node: { text: 'needs a node', cls: 'text-dim' },
  info: { text: 'nothing to check', cls: 'text-faint' },
};

function VerdictView({ walk, evaluation, onGo, onPath }: ViewProps) {
  const h = evaluation.hashes;
  const nodeRows = evaluation.rows.filter((r) => r.status === 'stateful').length;
  return (
    <div>
      <div className={`rounded border px-3 py-3 text-[17px] prose-text ${evaluation.invalid ? 'border-bad/50 bg-bad/5' : 'border-good/40 bg-good/5'}`}>
        <Verdict evaluation={evaluation} />
        {!evaluation.invalid && <div className="text-dim text-[13px] mt-1">{nodeRows} more check(s) need chain state: a node has the last word.</div>}
      </div>
      <Heading>stage by stage</Heading>
      {STAGES.map((stage, n) => {
        const mine = walk.steps.filter((s) => s.stage === stage.id);
        const status = STATUS_WORD[stageStatus(mine)];
        const first = walk.steps.findIndex((s) => s.stage === stage.id);
        const unreached = walk.death !== null && first > walk.death;
        return (
          <button key={stage.id} onClick={() => onGo(first)} className={`w-full flex items-baseline gap-2 py-1 px-1 text-left border-b border-edge/50 hover:bg-panel2 ${unreached ? 'opacity-40' : ''}`}>
            <span className="text-faint w-4">{n + 1}</span>
            <span className="text-ink w-32 shrink-0">{stage.label}</span>
            <span className="text-dim prose-text">{stage.question}</span>
            <span className={`ml-auto shrink-0 ${unreached ? 'text-faint' : status.cls}`}>{unreached ? 'not reached' : status.text}</span>
          </button>
        );
      })}
      {!('error' in h) && (
        <>
          <Heading>hashes</Heading>
          <Hash label="tx_hash" value={bytesToHex(h.txHash)} note="equal to sig_hash" />
          <Hash label="payload_hash" value={bytesToHex(h.payloadHash)} note="what peers announce" />
        </>
      )}
      <details className="mt-4">
        <summary className="cursor-pointer text-dim hover:text-ink">every rule, in one list ({evaluation.rows.length})</summary>
        <div className="mt-2">
          <RuleChecklist evaluation={evaluation} onHover={(row) => onPath(row ? rowPath(row) : null)} />
        </div>
      </details>
    </div>
  );
}

// ---------- the card ----------

function View(props: ViewProps) {
  const { step, decoded, evaluation, onPath, feeControls } = props;
  switch (step.view.kind) {
    case 'fields':
      return <FieldsView {...props} />;
    case 'elision':
      return <ElisionView {...props} />;
    case 'sighash':
      return <SigHashView {...props} />;
    case 'claims':
      return <ClaimsView {...props} />;
    case 'proof':
      return <ProofView {...props} />;
    case 'program':
      return <ProgramView {...props} />;
    case 'gas':
      return <GasMath tx={decoded.tx} evaluation={evaluation} onPath={onPath} />;
    case 'fee':
      return (
        <div>
          {feeControls && <div className="mb-3">{feeControls}</div>}
          <FeeBudgetView tx={decoded.tx} evaluation={evaluation} />
        </div>
      );
    case 'txhash':
      return <TxHashView {...props} />;
    case 'mempool':
      return <MempoolView {...props} />;
    case 'verdict':
      return <VerdictView {...props} />;
    case 'rules':
    case 'node':
      return null;
  }
}

export function StepCard(props: StepCardProps) {
  const { walk, at, onGo, onPath } = props;
  const step = walk.steps[at]!;
  const stageIndex = STAGES.findIndex((s) => s.id === step.stage);
  const stage = STAGES[stageIndex]!;
  const dead = walk.death !== null && at === walk.death;
  const unreached = walk.death !== null && at > walk.death;
  const failing = step.rows.filter((r) => r.status === 'fail');
  const view = <View {...props} step={step} />;
  return (
    <section className="border border-edge rounded bg-panel p-4 min-w-0">
      <div key={step.id} className="step-in">
        <div className="flex items-baseline gap-3 text-[11px] uppercase tracking-wider">
          <span className="text-accent">
            {stageIndex + 1} · {stage.label}
          </span>
          <span className="text-faint normal-case tracking-normal prose-text text-[13px]">{stage.question}</span>
          <a href={specUrl(step.anchor)} target="_blank" rel="noreferrer" className="ml-auto text-faint hover:text-accent normal-case tracking-normal underline shrink-0">
            {SPEC_PIN.eip} §{step.anchor}
          </a>
        </div>
        <h2 className="prose-text text-[22px] leading-7 text-white mt-2">{step.title}</h2>
        <p className="prose-text text-[15px] leading-6 text-ink mt-2 max-w-[46rem]">{step.text}</p>

        {dead && (
          <div className="mt-3 rounded border border-bad/60 bg-bad/10 px-3 py-2">
            <div className="text-bad prose-text text-[15px]">A node stops here: the transaction is invalid.</div>
            {step.fail && <div className="text-bad mt-1">{step.fail}</div>}
            {failing.map((r) => (
              <div key={r.id} className="text-bad mt-1">
                ✗ {r.title}
              </div>
            ))}
          </div>
        )}
        {unreached && (
          <div className="mt-3 rounded border border-edge bg-panel2 px-3 py-2 text-dim">
            A node never gets this far: the transaction was rejected at step {walk.death! + 1}.{' '}
            <button onClick={() => onGo(walk.death!)} className="text-bad underline">
              go there
            </button>
          </div>
        )}
      </div>

      {view && <div className="mt-4">{view}</div>}

      {step.rows.length > 0 && step.view.kind !== 'verdict' && (
        <div className="mt-4">
          <Heading>{step.view.kind === 'node' ? 'what a node looks up' : 'decided at this step · click a row for the reasoning'}</Heading>
          <RuleRows rows={step.rows} expandAll={step.view.kind === 'node'} onHover={(row) => onPath(row ? rowPath(row) : null)} />
        </div>
      )}
    </section>
  );
}
