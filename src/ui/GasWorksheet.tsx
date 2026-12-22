/** The gas worksheets: every term of §Gas Accounting, the fee budget, and the mempool budgets. */
import type { FrameTx } from '../core/frametx';
import type { Evaluation } from '../core/rules';
import { CONSTANTS as C, MODE, MODE_NAMES } from '../core/specs';
import { fmt } from './model';

function Row({ label, value, note, strong, warn }: { label: string; value: string; note?: string; strong?: boolean; warn?: boolean }) {
  return (
    <div className={`flex justify-between gap-4 py-[3px] ${strong ? 'border-t border-edge mt-1 pt-2 text-ink' : 'text-dim'}`}>
      <span>
        {label}
        {note && <span className={warn ? 'text-warn' : 'text-faint'}> · {note}</span>}
      </span>
      <span className={`tabular-nums shrink-0 ${strong ? 'text-accent' : 'text-ink'}`}>{value}</span>
    </div>
  );
}

const Heading = ({ children }: { children: string }) => (
  <div className="text-faint uppercase tracking-wider text-[11px] mb-1 mt-4 first:mt-0">{children}</div>
);

function Budget({ label, used, cap, capLabel }: { label: string; used: bigint; cap: bigint; capLabel: string }) {
  const ok = used <= cap;
  return (
    <div className="mt-2">
      <Row label={label} value={fmt(used)} />
      <Row label={capLabel} value={fmt(cap)} />
      <div className="h-2 rounded bg-panel2 overflow-hidden mt-1">
        <div className={`h-full ${ok ? 'bg-good' : 'bg-bad'}`} style={{ width: `${Math.min(100, Number((used * 100n) / (cap === 0n ? 1n : cap)))}%` }} />
      </div>
      <div className={`mt-1 ${ok ? 'text-good' : 'text-bad'}`}>{ok ? `fits with ${fmt(cap - used)} to spare` : `over by ${fmt(used - cap)}`}</div>
    </div>
  );
}

const pct = (part: bigint, whole: bigint): number => (whole === 0n ? 0 : Number((part * 10_000n) / whole) / 100);

/** max_gas as one bar: where the reservation comes from. */
function GasBar({ evaluation }: { evaluation: Evaluation }) {
  const g = evaluation.gas;
  const parts = [
    { label: 'intrinsic', value: g.intrinsic, cls: 'bg-accent' },
    { label: 'execution limits', value: g.sumExecution, cls: 'bg-[var(--f4)]' },
    { label: 'state limits', value: g.sumState, cls: 'bg-[var(--f1)]' },
  ];
  return (
    <div className="mb-4">
      <div className="flex h-5 rounded overflow-hidden bg-panel2">
        {parts.map((p) => (
          <div key={p.label} className={`${p.cls} h-full`} style={{ width: `${pct(p.value, g.standardGasLimit)}%` }} title={`${p.label}: ${fmt(p.value)}`} />
        ))}
      </div>
      <div className="flex gap-x-4 gap-y-1 flex-wrap mt-1 text-dim">
        {parts.map((p) => (
          <span key={p.label}>
            <span className={`inline-block w-2 h-2 rounded-sm mr-1 ${p.cls}`} />
            {p.label} <span className="text-ink tabular-nums">{fmt(p.value)}</span>
          </span>
        ))}
        <span className="ml-auto">
          = <span className="text-accent tabular-nums">{fmt(g.standardGasLimit)}</span>
        </span>
      </div>
    </div>
  );
}

interface GasProps {
  tx: FrameTx;
  evaluation: Evaluation;
  onPath?: (path: string | null) => void;
}

export function GasMath({ tx, evaluation, onPath }: GasProps) {
  const g = evaluation.gas;
  return (
    <div>
      <GasBar evaluation={evaluation} />
      <Heading>frame_tx_intrinsic_gas · execution gas charged outside any frame</Heading>
      <Row label="FRAME_TX_INTRINSIC_COST" value={fmt(g.intrinsicBase)} note="12,000 base minus the 3,000 ECDSA recovery, which proof frames now pay" />
      <Row label={`per frame x ${tx.frames.length}`} value={fmt(g.perFrame)} note="475 each: call overhead 100 + receipt entry 375" />
      <Row label="frame data" value={fmt(g.frameDataCost)} note="4 per zero byte, 16 per non-zero; proof bytes all at 16" />
      <Row label="value transfers" value={fmt(g.valueTransferCost)} note="6,000 per frame moving value to a target other than the sender" />
      <Row label="frame_tx_intrinsic_gas" value={fmt(g.intrinsic)} strong />

      <Heading>per frame · hover a row to see its limits in the bytes</Heading>
      <div className="grid grid-cols-[2rem_4.5rem_1fr_1fr_1fr_1fr] gap-x-3 text-dim" onMouseLeave={() => onPath?.(null)}>
        <span className="text-faint">#</span>
        <span className="text-faint">mode</span>
        <span className="text-faint text-right">execution</span>
        <span className="text-faint text-right">state</span>
        <span className="text-faint text-right">data cost</span>
        <span className="text-faint text-right">rlp bytes</span>
        {g.frames.map((f) => {
          const frame = tx.frames[f.index]!;
          const enter = (): void => onPath?.(`tx.frames[${f.index}].limits`);
          return (
            <div key={f.index} className="contents">
              <span onMouseEnter={enter} style={{ color: `var(--f${f.index % 6})` }}>
                {f.index}
              </span>
              <span onMouseEnter={enter} className={frame.mode === MODE.PROOF ? 'text-warn' : 'text-ink'}>
                {MODE_NAMES[frame.mode] ?? '?'}
              </span>
              <span onMouseEnter={enter} className="text-right tabular-nums text-ink">
                {fmt(frame.limits.execution)}
              </span>
              <span onMouseEnter={enter} className="text-right tabular-nums text-ink">
                {fmt(frame.limits.state)}
              </span>
              <span onMouseEnter={enter} className="text-right tabular-nums">
                {fmt(f.dataCost)}
              </span>
              <span onMouseEnter={enter} className="text-right tabular-nums">
                {f.encodedBytes}
              </span>
            </div>
          );
        })}
      </div>
      <div className="text-faint mt-1">a proof frame is charged its full execution limit whatever its verifier uses; other frames are refunded what they leave.</div>

      <Heading>standard_gas_limit · the reservation across both dimensions</Heading>
      <Row label="frame_tx_intrinsic_gas" value={fmt(g.intrinsic)} />
      <Row label="sum of limits.execution" value={fmt(g.sumExecution)} />
      <Row label="sum of limits.state" value={fmt(g.sumState)} note="EIP-8037 state gas, declared per frame, never mixed with execution" />
      <Row label="standard_gas_limit" value={fmt(g.standardGasLimit)} strong />

      <Heading>calldata floor · every encoded frame byte at 64 gas, protocol-verifier proofs at 48</Heading>
      <Row label="encoded frame bytes" value={fmt(g.contentBytes)} note="sum of len(rlp(frame)): targets, limits and values count, not just data" />
      <Row
        label="of which protocol-verifier proof bytes"
        value={fmt(g.proofFloorBytes)}
        note="48 each: the verifier accepts one length and only a valid proof, so they cannot carry arbitrary data"
      />
      <Row label="calldata_floor_gas" value={fmt(g.calldataFloorGas)} note={`9,000 + 64 x ${fmt(g.contentBytes - g.proofFloorBytes)} + 48 x ${fmt(g.proofFloorBytes)}`} strong />

      <div className="mt-4">
        <Row
          label="max_gas = max(standard, floor + sum state)"
          value={fmt(g.maxGas)}
          note={g.floorBinds ? 'the floor binds: bytes outweigh the declared work' : 'the standard limit binds'}
          strong
        />
        <Row
          label="EIP-7825 cap: max(intrinsic + sum execution, floor)"
          value={fmt(g.executionCapTerm)}
          note={g.withinTxMaxGas ? `within ${fmt(C.TX_MAX_GAS_LIMIT)}; state gas is outside this cap` : `over ${fmt(C.TX_MAX_GAS_LIMIT)}: invalid`}
          warn={!g.withinTxMaxGas}
        />
        <Row
          label="EIP-8037 cap: max_gas"
          value={fmt(g.maxGas)}
          note={g.withinTxMaxTotalGas ? `within ${fmt(C.TX_MAX_TOTAL_GAS_LIMIT)}; this one includes state gas` : `over ${fmt(C.TX_MAX_TOTAL_GAS_LIMIT)}: invalid`}
          warn={!g.withinTxMaxTotalGas}
        />
        <Row label="block reservation: execution / state" value={`${fmt(g.executionReservation)} / ${fmt(g.stateReservation)}`} note="exact per dimension" />
      </div>
    </div>
  );
}

export function FeeBudgetView({ tx, evaluation }: GasProps) {
  const g = evaluation.gas;
  const fee = evaluation.fee;
  return (
    <div>
      <Heading>fee budget · one max_fee for execution, state and blob gas</Heading>
      <Row label="max_gas" value={fmt(g.maxGas)} note="from the previous step" />
      <Row label="max_fee" value={`${fmt(tx.maxFee)} wei`} note="a total, not a per-gas price" />
      <Row label="max_priority_fee_per_gas" value={`${fmt(tx.maxPriorityFeePerGas)} wei`} />
      {g.blobGas > 0n && <Row label="blob_gas" value={fmt(g.blobGas)} note={`${tx.blobVersionedHashes.length} x 131,072`} />}
      {fee ? (
        <>
          <Row
            label="required_max_fee"
            value={`${fmt(fee.requiredMaxFee)} wei`}
            note={fee.covered ? 'max_gas x base fee + blob_gas x blob base fee' : 'exceeds max_fee: invalid in this block'}
            warn={!fee.covered}
          />
          <Row label="tip budget" value={`${fmt(fee.maxPriorityFee)} wei`} note="min(tip per gas x max_gas, max_fee - required_max_fee)" />
          <Row label="max_cost" value={`${fmt(fee.maxCost)} wei`} note="collected from the payer by APPROVE, refunded from at settlement" strong />
          <Row label="GASPRICE in every frame" value={`${fmt(fee.gasPrice)} wei`} note="base fee + tip budget / max_gas" />
        </>
      ) : (
        <div className="text-faint mt-1">
          required_max_fee, max_cost and GASPRICE depend on the including block's base fees: enter them above. Without blob fees, this budget
          breaks even at a base fee of {fmt(g.maxGas === 0n ? 0n : tx.maxFee / g.maxGas)} wei per gas.
        </div>
      )}
    </div>
  );
}

export function MempoolBudgets({ tx, evaluation }: GasProps) {
  const prefix = evaluation.prefix;
  if (!prefix) return <div className="text-faint">the frames do not start with the admitted prefix, so the mempool budgets do not apply.</div>;
  const prefixFrames = tx.frames.slice(0, prefix.endIndex + 1);
  return (
    <div>
      <Budget
        label={`sum of limits.execution over the prefix (frames 0..${prefix.endIndex}, proof and expiry frames included)`}
        used={prefixFrames.reduce((s, f) => s + f.limits.execution, 0n)}
        cap={evaluation.params.maxVerifyGas}
        capLabel="MAX_VERIFY_GAS (node policy)"
      />
      <Budget
        label="sum of limits.state over the prefix"
        used={prefixFrames.reduce((s, f) => s + f.limits.state, 0n)}
        cap={C.MAX_VERIFY_STATE_GAS}
        capLabel="MAX_VERIFY_STATE_GAS (bounds admitted state growth, not node work)"
      />
    </div>
  );
}
