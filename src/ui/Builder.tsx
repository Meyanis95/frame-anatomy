/**
 * The builder: a form over the decoded transaction. Every edit re-encodes
 * through the codec and replaces the input hex, so form and bytes cannot
 * disagree. Proof frames that claim a demo key can be re-signed on each edit.
 */
import { useState } from 'react';
import { bytesToHex, hexToBytes } from '../core/bytes';
import {
  DEMO_SENDER,
  DEMO_SPONSOR,
  expiryFrame,
  frame,
  isDemoClaim,
  limits,
  onlyVerify,
  pay,
  secp256k1ProofFrame,
  selfVerify,
  setDelegateFrame,
  setKeyFrame,
  signDemo,
} from '../core/build';
import { describeFlags, type Frame, type FrameTx } from '../core/frametx';
import { MODE, MODE_NAMES } from '../core/specs';
import { leftPad32, SECP256K1_VERIFIER } from '../core/verifiers';
import { parseAmount } from './model';

interface Props {
  tx: FrameTx;
  onChange: (tx: FrameTx) => void;
}

function Field({ label, value, onCommit, width = 'w-full' }: { label: string; value: string; onCommit: (v: string) => boolean; width?: string }) {
  const [draft, setDraft] = useState<string | null>(null);
  const [bad, setBad] = useState(false);
  return (
    <label className="flex items-center gap-2 min-w-0">
      <span className="text-faint shrink-0">{label}</span>
      <input
        value={draft ?? value}
        spellCheck={false}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => {
          if (draft !== null) {
            setBad(!onCommit(draft));
            setDraft(null);
          }
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
        }}
        className={`bg-panel2 border rounded px-2 py-[2px] min-w-0 ${width} ${bad ? 'border-bad' : 'border-edge'} text-ink focus:border-accent outline-none`}
      />
    </label>
  );
}

const tryHex = (v: string): Uint8Array | null => {
  try {
    return hexToBytes(v);
  } catch {
    return null;
  }
};

const Btn = ({ children, onClick, title }: { children: string; onClick: () => void; title?: string }) => (
  <button onClick={onClick} title={title} className="px-2 py-[2px] rounded border border-edge text-dim hover:text-ink hover:border-accent">
    {children}
  </button>
);

export function Builder({ tx, onChange }: Props) {
  const [autoSign, setAutoSign] = useState(true);
  const hasDemoClaims = tx.frames.some(isDemoClaim);

  const commit = (next: FrameTx): boolean => {
    try {
      onChange(autoSign ? signDemo(next).tx : next);
      return true;
    } catch {
      // e.g. a proof frame edited into a malformed claim: there is no signature hash to sign, keep the edit unsigned
      onChange(next);
      return true;
    }
  };
  const setTx = (patch: Partial<FrameTx>): boolean => commit({ ...tx, ...patch });
  const setFrame = (i: number, patch: Partial<Frame>): boolean =>
    commit({ ...tx, frames: tx.frames.map((f, j) => (j === i ? { ...f, ...patch } : f)) });
  const amount = (v: string, apply: (x: bigint) => boolean): boolean => {
    const x = parseAmount(v);
    return x === null ? false : apply(x);
  };
  const move = (i: number, d: number): void => {
    const j = i + d;
    if (j < 0 || j >= tx.frames.length) return;
    const frames = [...tx.frames];
    [frames[i], frames[j]] = [frames[j]!, frames[i]!];
    commit({ ...tx, frames });
  };
  const insertProof = (f: Frame): void => {
    const lead = tx.frames.findIndex((x) => x.mode !== MODE.PROOF);
    const at = lead === -1 ? tx.frames.length : lead;
    commit({ ...tx, frames: [...tx.frames.slice(0, at), f, ...tx.frames.slice(at)] });
  };
  const append = (f: Frame): boolean => commit({ ...tx, frames: [...tx.frames, f] });

  return (
    <div className="space-y-3">
      <div className="text-dim">
        Edits re-encode the transaction above. Any change to a frame changes the signature hash, so existing signatures stop verifying; the
        demo keys below are public and can re-sign for you.
      </div>
      <label className="flex items-center gap-2 text-dim">
        <input type="checkbox" checked={autoSign} onChange={(e) => setAutoSign(e.target.checked)} />
        re-sign secp256k1 proofs of the demo keys on every edit
        {!hasDemoClaims && <span className="text-faint">· no proof frame here claims a demo key</span>}
      </label>
      <div className="text-faint break-all">
        demo sender {bytesToHex(DEMO_SENDER)} · demo sponsor {bytesToHex(DEMO_SPONSOR)} · public keys, never fund them
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
        <Field label="chain_id" value={tx.chainId.toString()} onCommit={(v) => amount(v, (x) => setTx({ chainId: x }))} />
        <Field label="nonce" value={tx.nonce.toString()} onCommit={(v) => amount(v, (x) => setTx({ nonce: x }))} />
        <Field label="max_fee (wei)" value={tx.maxFee.toString()} onCommit={(v) => amount(v, (x) => setTx({ maxFee: x }))} />
        <Field
          label="max_priority_fee_per_gas"
          value={tx.maxPriorityFeePerGas.toString()}
          onCommit={(v) => amount(v, (x) => setTx({ maxPriorityFeePerGas: x }))}
        />
      </div>
      <Field
        label="sender"
        value={bytesToHex(tx.sender)}
        onCommit={(v) => {
          const b = tryHex(v);
          return b === null ? false : setTx({ sender: b });
        }}
      />

      {tx.frames.map((f, i) => (
        <div key={i} className="border border-edge rounded p-2 space-y-2">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-faint">frame {i}</span>
            <select
              value={f.mode}
              onChange={(e) => setFrame(i, { mode: Number(e.target.value) })}
              className="bg-panel2 border border-edge rounded px-1 py-[2px] text-ink"
            >
              {Object.entries(MODE_NAMES).map(([k, name]) => (
                <option key={k} value={k}>
                  {k} {name}
                </option>
              ))}
              {!(f.mode in MODE_NAMES) && <option value={f.mode}>{f.mode} (invalid)</option>}
            </select>
            <Field
              label="flags"
              width="w-14"
              value={`0x${f.flags.toString(16)}`}
              onCommit={(v) => {
                const n = Number(v);
                return Number.isInteger(n) && n >= 0 && n <= 255 ? setFrame(i, { flags: n }) : false;
              }}
            />
            <span className="text-faint">{describeFlags(f.mode, f.flags)}</span>
            <span className="ml-auto flex gap-1">
              <Btn onClick={() => move(i, -1)}>↑</Btn>
              <Btn onClick={() => move(i, 1)}>↓</Btn>
              <Btn onClick={() => commit({ ...tx, frames: tx.frames.filter((_, j) => j !== i) })}>remove</Btn>
            </span>
          </div>
          <Field
            label="target"
            value={f.target ? bytesToHex(f.target) : ''}
            onCommit={(v) => {
              if (v.trim() === '') return setFrame(i, { target: null });
              const b = tryHex(v);
              return b === null || b.length === 0 ? false : setFrame(i, { target: b });
            }}
          />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            <Field label="execution" value={f.limits.execution.toString()} onCommit={(v) => amount(v, (x) => setFrame(i, { limits: limits(x, f.limits.state) }))} />
            <Field label="state" value={f.limits.state.toString()} onCommit={(v) => amount(v, (x) => setFrame(i, { limits: limits(f.limits.execution, x) }))} />
            <Field label="value" value={f.value.toString()} onCommit={(v) => amount(v, (x) => setFrame(i, { value: x }))} />
          </div>
          <Field
            label={f.mode === MODE.PROOF ? 'data (claim || proof)' : 'data'}
            value={bytesToHex(f.data)}
            onCommit={(v) => {
              const b = tryHex(v);
              return b === null ? false : setFrame(i, { data: b });
            }}
          />
        </div>
      ))}

      <div className="flex gap-1 flex-wrap items-center">
        <span className="text-faint">add</span>
        <Btn onClick={() => insertProof(secp256k1ProofFrame(tx.sender))} title="a secp256k1 claim of the sender over the signature hash">
          proof: sender
        </Btn>
        <Btn onClick={() => insertProof(secp256k1ProofFrame(DEMO_SPONSOR))} title="a secp256k1 claim of the demo sponsor over the signature hash">
          proof: sponsor
        </Btn>
        <Btn onClick={() => append(selfVerify())} title="VERIFY, flags 0x3, on the sender: the only approval the public mempool admits">
          verify: execution + payment
        </Btn>
        <Btn onClick={() => append(onlyVerify())} title="VERIFY, flags 0x2, on the sender">
          verify: execution
        </Btn>
        <Btn onClick={() => append(pay(DEMO_SPONSOR))} title="VERIFY, flags 0x1, on the demo sponsor">
          verify: payment (sponsor)
        </Btn>
        <Btn onClick={() => append(expiryFrame(BigInt(Math.floor(Date.now() / 1000) + 3600)))} title="expires one hour from now">
          expiry
        </Btn>
        <Btn onClick={() => append(frame({ mode: MODE.SENDER, target: DEMO_SPONSOR, limits: limits(21_000n) }))}>SENDER call</Btn>
        <Btn onClick={() => append(frame({ mode: MODE.DEFAULT, target: DEMO_SPONSOR, limits: limits(30_000n) }))}>DEFAULT call</Btn>
        <Btn onClick={() => append(setDelegateFrame(DEMO_SPONSOR))} title="SET_DELEGATE_SELECTOR || delegate, to the sender itself">
          set-delegate
        </Btn>
        <Btn
          onClick={() => append(setKeyFrame(SECP256K1_VERIFIER, leftPad32(DEMO_SPONSOR)))}
          title="SET_KEY_SELECTOR || SECP256K1_VERIFIER || the demo sponsor's address, to the sender itself; add 'proof: sponsor' to prove the new key"
        >
          set-key
        </Btn>
      </div>
      <div className="flex gap-2 items-center flex-wrap">
        <span className="text-faint">nonce_keys</span>
        <Btn onClick={() => setTx({ nonceKeys: tx.nonceKeys.length ? [] : [1n] })}>{tx.nonceKeys.length ? 'clear (valid)' : 'add a key (breaks the reserved rule)'}</Btn>
        {!autoSign && hasDemoClaims && <Btn onClick={() => onChange(signDemo(tx).tx)}>re-sign now</Btn>}
      </div>
    </div>
  );
}
