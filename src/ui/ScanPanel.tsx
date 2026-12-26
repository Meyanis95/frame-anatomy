/** Static opcode scan of pasted runtime bytecode, for the three restricted contexts of EIP-8141. */
import { useMemo, useState } from 'react';
import { hexToBytes } from '../core/bytes';
import { scanBytecode, type ScanContext, type ScanResult } from '../core/scan';

const CONTEXTS: { key: ScanContext; label: string; blurb: string }[] = [
  {
    key: 'validation',
    label: "sender's VERIFY frame",
    blurb:
      "code the sender's VERIFY frame runs. Public-mempool policy: a listed opcode gets the transaction rejected by mempool nodes, not by consensus. State changes are the exception: any VERIFY frame is a STATICCALL, so they invalidate the transaction.",
  },
  {
    key: 'deploy',
    label: 'deploy frame initcode',
    blurb:
      "initcode a deploy frame runs to create the sender. Public-mempool policy: the same rules as the sender's VERIFY frame, except that it is not static, so it may write the storage of tx.sender and execute SETSELFDELEGATE. It must not execute CREATE, CREATE2 or SELFDESTRUCT.",
  },
  {
    key: 'pure',
    label: 'contract verifier (pure context)',
    blurb:
      'code a PROOF frame calls. Consensus: the verifier may only compute on its calldata and gas, using its own code and precompiles. A listed opcode that executes halts the frame, the claim does not hold, and the transaction is invalid.',
  },
];

export function ScanPanel() {
  const [code, setCode] = useState('');
  const [context, setContext] = useState<ScanContext>('validation');
  const result = useMemo((): (ScanResult & { size: number }) | { error: string } | null => {
    if (!code.trim()) return null;
    try {
      const bytes = hexToBytes(code);
      return { ...scanBytecode(bytes, context), size: bytes.length };
    } catch (e) {
      return { error: e instanceof Error ? e.message : String(e) };
    }
  }, [code, context]);
  const active = CONTEXTS.find((c) => c.key === context)!;

  return (
    <div className="space-y-3">
      <div className="flex gap-1">
        {CONTEXTS.map((c) => (
          <button
            key={c.key}
            onClick={() => setContext(c.key)}
            className={`px-2 py-1 rounded border ${context === c.key ? 'border-accent text-accent' : 'border-edge text-dim hover:text-ink'}`}
          >
            {c.label}
          </button>
        ))}
      </div>
      <div className="text-dim">
        Paste runtime bytecode: {active.blurb} The scan skips PUSH data but is static: a hit may be dead code, and amber findings depend on
        the trace. A clean scan is a good sign, not a proof.
      </div>
      <textarea
        value={code}
        onChange={(e) => setCode(e.target.value)}
        spellCheck={false}
        rows={5}
        placeholder="0x6080604052…"
        className="w-full bg-panel2 border border-edge rounded p-2 text-dim break-all focus:border-accent outline-none"
      />
      {result === null ? null : 'error' in result ? (
        <div className="text-bad">{result.error}</div>
      ) : (
        <div>
          {result.notes.map((n, i) => (
            <div key={i} className="text-bad mb-1">
              {n}
            </div>
          ))}
          <div className="mb-2">
            {result.findings.filter((f) => f.severity === 'banned').length === 0 ? (
              <span className="text-good">no banned opcode in {result.size} bytes</span>
            ) : (
              <span className="text-bad">{result.findings.filter((f) => f.severity === 'banned').length} banned opcode site(s)</span>
            )}
            {result.findings.some((f) => f.severity === 'conditional') && (
              <span className="text-warn"> · {result.findings.filter((f) => f.severity === 'conditional').length} trace-dependent</span>
            )}
          </div>
          <div className="max-h-72 overflow-auto space-y-[2px]">
            {result.findings.map((f, i) => (
              <div key={i} className="flex gap-3 items-baseline">
                <span className="text-faint w-16 shrink-0">0x{f.offset.toString(16).padStart(4, '0')}</span>
                <span className={`w-28 shrink-0 ${f.severity === 'banned' ? 'text-bad' : 'text-warn'}`}>{f.name}</span>
                <span className="text-dim">{f.note}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
