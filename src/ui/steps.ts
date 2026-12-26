/**
 * The walk: one ordered list of steps that follows a frame transaction from raw
 * bytes to a node's verdict. Every step says what happens in plain words, which
 * bytes are involved, and which rules are decided there.
 *
 * Pure data, no JSX: the step card renders a step from its `view`.
 */
import { bytesToHex } from '../core/bytes';
import { findNode, resolvedTarget, type DecodedFrameTx, type FrameTx } from '../core/frametx';
import type { Span } from '../core/rlp';
import { defaultCodeOp, frameSpecies, isExpiryFrame, scopeOf, targetsSender, type Evaluation, type RuleRow } from '../core/rules';
import { APPROVE_EXECUTION, APPROVE_PAYMENT, MODE, MODE_NAMES } from '../core/specs';

export const STAGES = [
  { id: 'bytes', label: 'bytes', question: 'What is in these bytes?' },
  { id: 'structure', label: 'structure', question: 'Is it well-formed?' },
  { id: 'sighash', label: 'signature hash', question: 'What exactly gets signed?' },
  { id: 'proofs', label: 'proofs', question: 'Who authorized it?' },
  { id: 'frames', label: 'frames', question: 'What runs, and as whom?' },
  { id: 'gas', label: 'gas & fees', question: 'What can it cost?' },
  { id: 'txhash', label: 'tx hash', question: 'What identifies it?' },
  { id: 'verdict', label: 'verdict', question: 'Would a node take it?' },
] as const;
export type StageId = (typeof STAGES)[number]['id'];

export interface Mark {
  span: Span;
  /** a CSS tone: focus, f0..f5 (one per frame), key, msg, proof, cut */
  tone: string;
  label?: string;
}

export type View =
  | { kind: 'fields'; paths: string[] }
  | { kind: 'rules' }
  | { kind: 'elision' }
  | { kind: 'sighash' }
  | { kind: 'claims' }
  | { kind: 'proof'; proofIndex: number }
  | { kind: 'program'; current: number | null; end: boolean }
  | { kind: 'gas' }
  | { kind: 'fee' }
  | { kind: 'txhash' }
  | { kind: 'mempool' }
  | { kind: 'node' }
  | { kind: 'verdict' };

export type StepStatus = 'ok' | 'fail' | 'warn' | 'node' | 'info';

export interface Step {
  id: string;
  stage: StageId;
  title: string;
  text: string;
  /** heading anchor in the pinned spec */
  anchor: string;
  marks: Mark[];
  /** grey out every byte that is not marked */
  dim: boolean;
  /** the rules decided at this step */
  rows: RuleRow[];
  /** a failure that is not a rule row (no signature hash) */
  fail?: string;
  view: View;
  status: StepStatus;
}

export interface Walk {
  steps: Step[];
  /** index of the first step where a consensus rule fails: a node stops there */
  death: number | null;
  approvals: ApprovalTrace[];
}

export const frameTone = (i: number): string => `f${i % 6}`;

// ---------- approval context, frame by frame ----------

export interface ApprovalTrace {
  /** state after the frame, assuming it succeeds and approves everything its flags allow */
  senderApproved: boolean;
  payer: string | null;
  /** what this frame changes */
  events: string[];
  problem: string | null;
}

/**
 * The best case of §Behavior and §APPROVE: each frame succeeds and calls
 * APPROVE with every scope its flags allow. Real execution can only do less,
 * so a light that stays off here stays off on a node.
 */
export function simulateApprovals(tx: FrameTx): ApprovalTrace[] {
  let senderApproved = false;
  let payer: string | null = null;
  return tx.frames.map((f) => {
    const events: string[] = [];
    let problem: string | null = null;
    if (f.mode === MODE.SENDER && !senderApproved)
      problem = 'a SENDER frame runs as tx.sender, but sender_approved is still false: the transaction is invalid';
    if (f.mode !== MODE.PROOF && !isExpiryFrame(f)) {
      const scope = scopeOf(f);
      if (scope & APPROVE_EXECUTION) {
        if (!targetsSender(tx, f)) events.push('APPROVE(EXECUTION) would revert: only the sender can approve its own execution');
        else if (senderApproved) events.push('APPROVE(EXECUTION) would revert: sender_approved is already true');
        else {
          senderApproved = true;
          events.push('sets sender_approved');
        }
      }
      if (scope & APPROVE_PAYMENT) {
        if (!senderApproved) events.push('APPROVE(PAYMENT) would revert: sender_approved is still false');
        else if (payer !== null) events.push('APPROVE(PAYMENT) would revert: payer is already set');
        else {
          payer = bytesToHex(resolvedTarget(tx, f));
          events.push('sets payer, bumps the nonce, collects max_cost');
        }
      }
    }
    return { senderApproved, payer, events, problem };
  });
}

// ---------- rule row -> bytes ----------

const ROW_PATHS: Record<string, string> = {
  'nonce-keys-empty': 'tx.nonceKeys',
  'nonce-range': 'tx.nonce',
  nonce: 'tx.nonce',
  'sender-length': 'tx.sender',
  'frame-count': 'tx.frames',
  'blob-hashes': 'tx.blobVersionedHashes',
  'blob-count': 'tx.blobVersionedHashes',
  'blob-sidecar': 'tx.blobVersionedHashes',
  'chain-id': 'tx.chainId',
  'fee-covers': 'tx.fees',
  'payer-balance': 'tx.fees',
  'fee-range': 'tx.fees',
  'sender-balance': 'tx.fees',
  'pending-slot': 'tx.sender',
  'deploy-nonce': 'tx.nonce',
};

/** The field a rule row is about, for highlighting its bytes on hover. */
export function rowPath(row: RuleRow): string | null {
  const known = ROW_PATHS[row.id];
  if (known) return known;
  const hit = /frame (\d+)/.exec(`${row.title} ${row.message ?? ''} ${row.actual ?? ''}`);
  return hit ? `tx.frames[${hit[1]}]` : null;
}

// ---------- the walk ----------

const CONSENSUS = new Set(['envelope', 'frames', 'approval', 'proofs', 'gas']);

function statusOf(rows: RuleRow[], fail: string | undefined): StepStatus {
  if (fail !== undefined || rows.some((r) => r.status === 'fail' && CONSENSUS.has(r.group))) return 'fail';
  if (rows.some((r) => r.status === 'fail' || r.status === 'unverified')) return 'warn';
  if (rows.some((r) => r.status === 'pass')) return 'ok';
  if (rows.some((r) => r.status === 'stateful')) return 'node';
  return 'info';
}

function frameText(tx: FrameTx, i: number): string {
  const f = tx.frames[i]!;
  if (isExpiryFrame(f)) return 'Reverts once block.timestamp passes its 8-byte deadline, which invalidates the transaction.';
  if (f.mode === MODE.VERIFY) return 'Runs the target as a STATICCALL. All it can do is APPROVE, within its flags. If it reverts, the transaction is invalid.';
  const op = defaultCodeOp(tx, f);
  if (op === 'set-delegate') return 'If the sender runs the default code, this writes an ECDSA-disabled delegation to the given address: the account moves to that wallet.';
  if (op === 'set-key') return 'If the sender runs the default code, this stores a new verifier and key for the account. The first time, it also turns the ECDSA key off for good.';
  if (op === 'vouch') return 'If the sender runs the default code, this vouches for one ecRecover signature of the account, for the rest of the transaction.';
  if (f.mode === MODE.SENDER)
    return `Called with caller = tx.sender, which needs sender_approved. The only mode that may carry value.${f.flags & 4 ? ' Atomic: it succeeds or fails with the next frame.' : ''}`;
  if (f.mode === MODE.DEFAULT) return 'Called by ENTRY_POINT with no special authority: a deploy before the payer is set, a post-operation after.';
  return 'This frame has a mode the spec does not define.';
}

export function buildWalk(decoded: DecodedFrameTx, evaluation: Evaluation): Walk {
  const { tx, tree } = decoded;
  const fr = tx.frames;
  const approvals = simulateApprovals(tx);
  const taken = new Set<string>();
  const steps: Step[] = [];

  const mark = (path: string, tone: string, label?: string): Mark[] => {
    const node = findNode(tree, path);
    return node ? [{ span: node.span, tone, ...(label !== undefined ? { label } : {}) }] : [];
  };
  const frameMarks = (indices: number[]): Mark[] =>
    indices.flatMap((i) => mark(`tx.frames[${i}]`, frameTone(i), `frame ${i} · ${MODE_NAMES[fr[i]!.mode] ?? 'invalid'}`));
  /** take the rows matching `pred` that no earlier step took */
  const take = (pred: (r: RuleRow) => boolean): RuleRow[] => {
    const rows = evaluation.rows.filter((r) => !taken.has(r.id) && pred(r));
    for (const r of rows) taken.add(r.id);
    return rows;
  };
  const push = (s: Omit<Step, 'status' | 'dim' | 'rows' | 'marks'> & { rows?: RuleRow[]; marks?: Mark[]; dim?: boolean }): void => {
    const rows = s.rows ?? [];
    const marks = s.marks ?? [];
    steps.push({ ...s, rows, marks, dim: s.dim ?? marks.length > 0, status: statusOf(rows, s.fail) });
  };

  const all = fr.map((_, i) => i);
  const proofIdx = all.filter((i) => fr[i]!.mode === MODE.PROOF);
  const execIdx = all.filter((i) => fr[i]!.mode !== MODE.PROOF);

  // ---- 1. bytes ----
  push({
    id: 'bytes.type',
    stage: 'bytes',
    title: 'One byte says: this is a frame transaction',
    text: '0x06 is the transaction type. The rest is one RLP list of seven fields, and none of them is a signature.',
    anchor: 'payload-encoding',
    marks: mark('type', 'focus', 'type byte'),
    view: { kind: 'fields', paths: ['type', 'tx'] },
  });
  push({
    id: 'bytes.sender',
    stage: 'bytes',
    title: 'The sender is written down, not recovered',
    text: 'The sender is a plain field, not recovered from a signature. Nothing here proves it: the frames must.',
    anchor: 'outer-transaction-payload',
    marks: mark('tx.sender', 'focus', 'sender'),
    view: { kind: 'fields', paths: ['tx.sender'] },
  });
  push({
    id: 'bytes.replay',
    stage: 'bytes',
    title: 'Replay protection: chain_id, nonce, and a reserved slot',
    text: 'chain_id pins the chain, nonce the position. nonce_keys is reserved and must stay empty.',
    anchor: 'outer-transaction-payload',
    marks: [...mark('tx.chainId', 'f0', 'chain_id'), ...mark('tx.nonceKeys', 'f1', 'nonce_keys'), ...mark('tx.nonce', 'f2', 'nonce')],
    view: { kind: 'fields', paths: ['tx.chainId', 'tx.nonceKeys', 'tx.nonce'] },
  });
  push({
    id: 'bytes.frames',
    stage: 'bytes',
    title: `${fr.length} frame${fr.length === 1 ? '' : 's'}: the transaction is a short program`,
    text: 'Each frame is one call: mode, flags, target, two gas limits, value, data. They run in order and keep their colour.',
    anchor: 'frame-object',
    marks: frameMarks(all),
    view: { kind: 'fields', paths: ['tx.frames'] },
  });
  push({
    id: 'bytes.fees',
    stage: 'bytes',
    title: 'Fees: one budget for everything',
    text: 'max_fee is one total in wei for execution, state and blob gas. Only the tip is per gas.',
    anchor: 'outer-transaction-payload',
    marks: [...mark('tx.fees', 'focus', 'fees'), ...(tx.blobVersionedHashes.length > 0 ? mark('tx.blobVersionedHashes', 'f1', 'blob hashes') : [])],
    view: { kind: 'fields', paths: ['tx.fees', 'tx.blobVersionedHashes'] },
  });

  // ---- 2. structure ----
  push({
    id: 'structure.envelope',
    stage: 'structure',
    title: 'The envelope obeys its limits',
    text: 'Checked by reading alone, before anything runs. Fail here and it is not a transaction.',
    anchor: 'constraints',
    marks: [...mark('tx.nonceKeys', 'focus'), ...mark('tx.nonce', 'focus'), ...mark('tx.sender', 'focus'), ...mark('tx.blobVersionedHashes', 'focus')],
    rows: take((r) => r.group === 'envelope'),
    view: { kind: 'rules' },
  });
  push({
    id: 'structure.frames',
    stage: 'structure',
    title: 'Every frame has a legal shape',
    text: 'Still just reading: legal modes, targets, values, flags and atomic batches.',
    anchor: 'constraints',
    marks: frameMarks(all),
    rows: take((r) => r.group === 'frames'),
    view: { kind: 'rules' },
  });

  // ---- 3. signature hash ----
  const noHash = 'error' in evaluation.hashes ? evaluation.hashes.error : undefined;
  push({
    id: 'sighash.elide',
    stage: 'sighash',
    title: proofIdx.length > 0 ? 'The proofs are cut out before hashing' : 'Nothing to cut: the whole transaction is signed',
    text: proofIdx.length > 0 ? 'A signature cannot sign itself, so each proof is replaced by its 4-byte length and its frame is flagged as elided. The struck bytes are not signed.' : 'No proof frame, so the bytes hashed are exactly the bytes on the left.',
    anchor: 'signature-hash',
    marks: proofIdx.flatMap((i) => mark(`tx.frames[${i}].data.proof`, 'cut', 'proof bytes: not signed')),
    dim: false,
    ...(noHash !== undefined ? { fail: `this transaction has no signature hash: ${noHash}` } : {}),
    view: { kind: 'elision' },
  });
  push({
    id: 'sighash.hash',
    stage: 'sighash',
    title: 'SHAKE256 gives 40 bytes; the first 32 are the signature hash',
    text: 'SHAKE256, squeezed to 40 bytes. The first 32 are what every signer signs.',
    anchor: 'signature-hash',
    dim: false,
    view: { kind: 'sighash' },
  });

  // ---- 4. proofs ----
  push({
    id: 'proofs.claims',
    stage: 'proofs',
    title: proofIdx.length > 0 ? `${proofIdx.length} claim${proofIdx.length === 1 ? '' : 's'} to settle before anything runs` : 'No proof frames: nothing is proven up front',
    text: proofIdx.length > 0 ? 'A PROOF frame carries a claim, "this key authorizes this message", and its proof. Later frames never see the proof: they ask HASCLAIM.' : 'Signatures live in PROOF frames. With none, only account code that needs no signature can validate this.',
    anchor: 'proof-frames',
    marks: frameMarks(proofIdx),
    rows: take((r) => r.id === 'proofs-lead' || r.id === 'proof-zero-fields'),
    view: { kind: 'claims' },
  });
  evaluation.proofs.forEach((p, proofIndex) => {
    const i = p.frameIndex;
    const data = `tx.frames[${i}].data`;
    push({
      id: `proofs.${i}`,
      stage: 'proofs',
      title: `Frame ${i}: does the claim hold?`,
      text: p.kind === 'contract' ? 'A contract verifier: a node runs it on claim || proof with no access to state. No verdict here.' : p.kind === 'leansphincs' ? 'The leanSPHINCS protocol verifier. Only the shape of the input is checked here, not the signature.' : 'The secp256k1 protocol verifier recovers the signer from v, r, s and compares it with the key. Run for real, in your browser.',
      anchor: p.kind === 'contract' ? 'pure-context' : 'protocol-verifiers',
      marks: [
        ...mark(`tx.frames[${i}]`, frameTone(i), `frame ${i}`),
        ...mark(`tx.frames[${i}].target`, 'focus', 'verifier'),
        ...mark(`${data}.key`, 'key', 'key'),
        ...mark(`${data}.msg`, 'msg', 'msg'),
        ...mark(`${data}.proof`, 'proof', 'proof'),
      ],
      rows: take((r) => r.id === `claim-${i}` || r.id === `proof-gas-${i}` || r.id === `proof-${i}`),
      view: { kind: 'proof', proofIndex },
    });
  });

  // ---- 5. frames ----
  push({
    id: 'frames.program',
    stage: 'frames',
    title: 'Two switches start off: sender_approved and payer',
    text: 'Only APPROVE flips these switches, and only from a frame whose flags allow it.',
    anchor: 'behavior',
    marks: frameMarks(execIdx),
    view: { kind: 'program', current: null, end: false },
  });
  for (const i of execIdx) {
    const f = fr[i]!;
    const orphan = approvals[i]!.problem !== null;
    push({
      id: `frames.${i}`,
      stage: 'frames',
      title: `Frame ${i}: ${MODE_NAMES[f.mode] ?? 'invalid mode'} · ${frameSpecies(tx, f)}`,
      text: frameText(tx, i),
      anchor: isExpiryFrame(f) ? 'expiry-verifier-frame' : defaultCodeOp(tx, f) ? `${defaultCodeOp(tx, f)}-operation` : 'mode',
      marks: mark(`tx.frames[${i}]`, frameTone(i), `frame ${i}`),
      rows: take(
        (r) =>
          r.id === `verify-${i}` ||
          r.id === `expiry-${i}` ||
          r.id === `set-delegate-${i}` ||
          r.id === `set-key-${i}` ||
          r.id === `vouch-${i}` ||
          (r.id === 'sender-approved' && orphan && approvals.findIndex((a) => a.problem !== null) === i),
      ),
      view: { kind: 'program', current: i, end: false },
    });
  }
  push({
    id: 'frames.end',
    stage: 'frames',
    title: 'After the last frame: someone must have agreed to pay',
    text: 'If nobody approved payment, the transaction is invalid, whatever its frames did.',
    anchor: 'behavior',
    rows: take((r) => r.group === 'approval'),
    view: { kind: 'program', current: null, end: true },
  });

  // ---- 6. gas ----
  push({
    id: 'gas.limits',
    stage: 'gas',
    title: 'The gas a block must reserve',
    text: 'Intrinsic cost, plus every frame\'s execution and state limits, with a floor of 64 gas per encoded frame byte (48 for the proof of a protocol verifier).',
    anchor: 'gas-accounting',
    marks: all.flatMap((i) => mark(`tx.frames[${i}].limits`, frameTone(i), `limits of frame ${i}`)),
    rows: take((r) => r.group === 'gas' && r.id !== 'fee-covers'),
    view: { kind: 'gas' },
  });
  push({
    id: 'gas.fee',
    stage: 'gas',
    title: 'The fee budget: does max_fee cover the worst case?',
    text: 'The payer is charged the worst case up front and refunded the rest. Enter base fees to get a verdict.',
    anchor: 'fee-budget',
    marks: [...mark('tx.fees', 'focus', 'fees'), ...(tx.blobVersionedHashes.length > 0 ? mark('tx.blobVersionedHashes', 'f1', 'blob hashes') : [])],
    rows: take((r) => r.id === 'fee-covers' || r.id === 'payer-balance'),
    view: { kind: 'fee' },
  });

  // ---- 7. tx hash ----
  push({
    id: 'txhash.bind',
    stage: 'txhash',
    title: 'The transaction hash is the signature hash',
    text: proofIdx.length > 0
      ? 'A wallet knows it before any proof exists, and swapping a proof for another of the same length does not change it. Peers need to tell such variants apart, so they announce the payload hash: keccak256 of the exact bytes.'
      : 'It is the 32-byte signature hash. Peers announce the payload hash instead: keccak256 of the exact bytes.',
    anchor: 'transaction-hash',
    marks: proofIdx.flatMap((i) => mark(`tx.frames[${i}].data.proof`, 'proof', `proof of frame ${i}: only the payload hash covers it`)),
    dim: false,
    view: { kind: 'txhash' },
  });

  // ---- 8. verdict ----
  push({
    id: 'verdict.mempool',
    stage: 'verdict',
    title: evaluation.prefix ? 'Public mempool: the sender approves and pays in one frame' : 'Public mempool: not the admitted prefix',
    text: 'A mempool node simulates the frames up to the payer for free, so it admits one shape only: proofs, an optional deadline, an optional frame in which the sender deploys itself, then the sender approving execution and payment. Failing here means not propagated, not invalid.',
    anchor: 'structural-rules',
    marks: evaluation.prefix ? frameMarks(all.filter((i) => i <= evaluation.prefix!.endIndex)) : [],
    rows: take((r) => r.group === 'mempool' || r.id.startsWith('deploy-') || r.id === 'trace-rules' || r.id === 'sender-balance' || r.id === 'pending-slot'),
    view: { kind: 'mempool' },
  });
  push({
    id: 'verdict.node',
    stage: 'verdict',
    title: 'What only a node can check',
    text: 'These need the chain. This page never guesses: it says what a node looks up.',
    anchor: 'behavior',
    rows: take((r) => r.group === 'stateful'),
    view: { kind: 'node' },
  });
  push({
    id: 'verdict.final',
    stage: 'verdict',
    title: 'The verdict',
    text: 'Click a stage to go back to it.',
    anchor: 'mempool',
    rows: take(() => true),
    view: { kind: 'verdict' },
  });

  const death = steps.findIndex((s) => s.status === 'fail');
  return { steps, death: death === -1 ? null : death, approvals };
}

/** The step to show for `id`: the step itself, else the first step of its stage, else the start. */
export function resolveStep(steps: Step[], id: string): number {
  const exact = steps.findIndex((s) => s.id === id);
  if (exact !== -1) return exact;
  const stage = id.split('.')[0];
  const first = steps.findIndex((s) => s.stage === stage);
  return first === -1 ? 0 : first;
}
