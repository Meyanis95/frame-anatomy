/** Rule rows: one row per check, each linked to its section of the pinned spec. */
import { useState } from 'react';
import type { Evaluation, RuleGroup, RuleRow, RuleStatus } from '../core/rules';
import { SPEC_PIN, specUrl } from '../core/specs';

const GROUPS: { key: RuleGroup; label: string; hint?: string }[] = [
  { key: 'envelope', label: 'Envelope' },
  { key: 'frames', label: 'Frames' },
  { key: 'approval', label: 'Approval reachability', hint: 'derived: necessary for payer and sender_approved to ever be set' },
  { key: 'proofs', label: 'Proof frames' },
  { key: 'gas', label: 'Gas and fees' },
  { key: 'mempool', label: 'Public mempool', hint: 'policy, not consensus: failing here means "not propagated", not "invalid"' },
  { key: 'stateful', label: 'Needs a node', hint: 'chain state or execution; this page never fakes a verdict for these' },
];

const STATUS: Record<RuleStatus, { chip: string; text: string }> = {
  pass: { chip: 'bg-good/15 text-good', text: 'pass' },
  fail: { chip: 'bg-bad/15 text-bad', text: 'FAIL' },
  stateful: { chip: 'bg-state/25 text-dim', text: 'node' },
  unverified: { chip: 'bg-warn/15 text-warn', text: 'unver.' },
  na: { chip: 'bg-panel2 text-faint', text: 'n/a' },
};

export function Verdict({ evaluation }: { evaluation: Evaluation }) {
  const unverified = evaluation.rows.filter((r) => r.status === 'unverified').length;
  if (evaluation.invalid) {
    const n = evaluation.rows.filter((r) => r.status === 'fail' && r.group !== 'mempool').length;
    return <span className="text-bad">invalid: {n} consensus rule(s) fail</span>;
  }
  return (
    <span>
      <span className="text-good">no stateless rule fails</span>
      {evaluation.mempoolIneligible && <span className="text-warn"> · not eligible for the public mempool</span>}
      {unverified > 0 && <span className="text-warn"> · {unverified} check(s) not run here</span>}
    </span>
  );
}

interface RowsProps {
  rows: RuleRow[];
  /** show every row's explanation without a click */
  expandAll?: boolean;
  onHover?: (row: RuleRow | null) => void;
}

export function RuleRows({ rows, expandAll = false, onHover }: RowsProps) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div onMouseLeave={() => onHover?.(null)}>
      {rows.map((row) => {
        const style = STATUS[row.status];
        const expanded = expandAll || open === row.id;
        return (
          <div key={row.id} className="border-b border-edge/50 last:border-0" onMouseEnter={() => onHover?.(row)}>
            <button onClick={() => setOpen(open === row.id ? null : row.id)} className="w-full flex items-baseline gap-2 py-1 text-left hover:bg-panel2 rounded-sm px-1">
              <span className={`shrink-0 w-12 text-center rounded px-1 text-[11px] ${style.chip}`}>{style.text}</span>
              <span className={row.status === 'stateful' ? 'text-dim' : 'text-ink'}>{row.title}</span>
              {row.actual && <span className="text-faint ml-auto shrink-0 pl-2 text-right break-all">{row.actual}</span>}
            </button>
            {(expanded || row.status === 'fail') && (
              <div className="pl-14 pb-2 text-dim">
                {row.message && <div className={row.status === 'fail' ? 'text-bad' : ''}>{row.message}</div>}
                {expanded && (
                  <a href={specUrl(row.anchor)} target="_blank" rel="noreferrer" className="text-faint hover:text-accent underline">
                    {SPEC_PIN.eip} @ {SPEC_PIN.short} #{row.anchor}
                  </a>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/** Every rule at once, grouped: the reference view behind the walk. */
export function RuleChecklist({ evaluation, onHover }: { evaluation: Evaluation; onHover?: (row: RuleRow | null) => void }) {
  return (
    <div>
      {GROUPS.map(({ key, label, hint }) => {
        const rows = evaluation.rows.filter((r) => r.group === key);
        if (rows.length === 0) return null;
        return (
          <div key={key} className="mb-3">
            <div className="text-faint uppercase tracking-wider text-[11px] mb-1">
              {label}
              {hint && <span className="normal-case tracking-normal"> · {hint}</span>}
            </div>
            <RuleRows rows={rows} {...(onHover ? { onHover } : {})} />
          </div>
        );
      })}
    </div>
  );
}
