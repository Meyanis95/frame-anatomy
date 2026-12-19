/**
 * The rule engine: every check a node applies to a frame transaction, as rows.
 *
 * Four kinds of verdict, never mixed up:
 *  - pass / fail  : decided from the transaction bytes alone.
 *  - stateful     : needs chain state or EVM execution; the row says exactly
 *                   what a node looks up, and is never shown green.
 *  - unverified   : decidable without state, but not implemented here
 *                   (leanSPHINCS signature verification).
 *
 * Groups 'envelope', 'frames', 'approval', 'proofs' and 'gas' are consensus
 * validity (§Constraints, §Proof Frames, §Behavior, §Gas Accounting). Group
 * 'mempool' is public-mempool policy (§Mempool): failing it makes a
 * transaction non-propagatable, not invalid.
 */
import { bytesEqual, bytesToBigint, bytesToHex, hexToBytes } from './bytes';
import { resolvedTarget, type Frame, type FrameTx } from './frametx';
import { feeBudget, gasBreakdown, type FeeBudget, type GasBreakdown } from './gas';
import { computeHashes, type Hashes } from './hashes';
import {
  APPROVE_EXECUTION,
  APPROVE_PAYMENT,
  APPROVE_SCOPE_MASK,
  ATOMIC_BATCH_FLAG,
  CONSTANTS as C,
  MODE,
  MODE_NAMES,
  SCOPE_NAMES,
} from './specs';
import {
  defaultCodeClaim,
  evaluateProofs,
  EXPIRY_VERIFIER,
  findClaim,
  protocolVerifierMinGas,
  SECP256K1_VERIFIER,
  type ProofVerdict,
} from './verifiers';

export type RuleStatus = 'pass' | 'fail' | 'stateful' | 'unverified' | 'na';
export type RuleGroup = 'envelope' | 'frames' | 'approval' | 'proofs' | 'gas' | 'mempool' | 'stateful';

export interface RuleRow {
  id: string;
  group: RuleGroup;
  title: string;
  /** heading anchor in the pinned spec text */
  anchor: string;
  status: RuleStatus;
  /** short actual value shown on the row */
  actual?: string;
  /** longer explanation, shown when the row is open or failing */
  message?: string;
}

export interface EvalParams {
  /** node policy; spec default 100,000 */
  maxVerifyGas: bigint;
  /** the including block's base fees; null = unknown, the fee check stays stateful */
  baseFeePerGas: bigint | null;
  blobBaseFee: bigint | null;
}

export const DEFAULT_PARAMS: EvalParams = { maxVerifyGas: C.MAX_VERIFY_GAS, baseFeePerGas: null, blobBaseFee: null };

export type PrefixShape = 'self_verify' | 'deploy + self_verify' | 'only_verify + pay' | 'deploy + only_verify + pay';

export interface ValidationPrefix {
  shape: PrefixShape;
  proofIndices: number[];
  expiryIndex: number | null;
  deployIndex: number | null;
  /** the self_verify or only_verify frame */
  verifyIndex: number;
  /** the frame that sets payer: the self_verify frame, or the pay frame */
  payIndex: number;
  /** last frame of the prefix; frames after it are the execution body */
  endIndex: number;
}

export interface Evaluation {
  params: EvalParams;
  rows: RuleRow[];
  gas: GasBreakdown;
  fee: FeeBudget | null;
  hashes: Hashes | { error: string };
  proofs: ProofVerdict[];
  prefix: ValidationPrefix | null;
  /** why no recognized prefix was found */
  prefixReason: string | null;
  /** any consensus-group row failing */
  invalid: boolean;
  /** valid as far as we can tell, but a mempool row fails */
  mempoolIneligible: boolean;
}

// ---------- frame helpers ----------

export const scopeOf = (f: Frame): number => f.flags & APPROVE_SCOPE_MASK;
export const isAtomic = (f: Frame): boolean => (f.flags & ATOMIC_BATCH_FLAG) !== 0;
export const isExpiryFrame = (f: Frame): boolean =>
  f.mode === MODE.VERIFY && f.target !== null && bytesEqual(f.target, EXPIRY_VERIFIER);
export const targetsSender = (tx: FrameTx, f: Frame): boolean => f.target === null || bytesEqual(f.target, tx.sender);
const SET_DELEGATE_SELECTOR = hexToBytes(C.SET_DELEGATE_SELECTOR);
export const isSetDelegateFrame = (tx: FrameTx, f: Frame): boolean =>
  f.mode === MODE.SENDER && targetsSender(tx, f) && f.data.length >= 4 && bytesEqual(f.data.subarray(0, 4), SET_DELEGATE_SELECTOR);

/** The mempool's name for a frame (§Mode Subclassifications), from its static fields. */
export function frameSpecies(tx: FrameTx, f: Frame): string {
  if (f.mode === MODE.PROOF) return 'proof';
  if (isExpiryFrame(f)) return 'expiry_verify';
  if (f.mode === MODE.VERIFY) return ['verify (no scope)', 'pay', 'only_verify', 'self_verify'][scopeOf(f)]!;
  if (f.mode === MODE.SENDER) return isSetDelegateFrame(tx, f) ? 'user_op (set-delegate)' : 'user_op';
  if (f.mode === MODE.DEFAULT) return 'default';
  return 'invalid mode';
}

// ---------- prefix recognition (§Public Mempool-recognized Validation Prefixes) ----------

export function recognizePrefix(tx: FrameTx): { prefix: ValidationPrefix } | { reason: string } {
  const fr = tx.frames;
  let i = 0;
  const proofIndices: number[] = [];
  while (i < fr.length && fr[i]!.mode === MODE.PROOF) proofIndices.push(i++);
  let expiryIndex: number | null = null;
  if (i < fr.length && isExpiryFrame(fr[i]!)) expiryIndex = i++;
  let deployIndex: number | null = null;
  if (i + 1 < fr.length && fr[i]!.mode === MODE.DEFAULT && fr[i]!.flags === 0 && fr[i + 1]!.mode === MODE.VERIFY) deployIndex = i++;
  const v = fr[i];
  if (!v) return { reason: 'there is no frame left to validate after the proof / expiry frames' };
  if (v.mode !== MODE.VERIFY)
    return { reason: `frame ${i} is ${MODE_NAMES[v.mode] ?? 'an invalid mode'} where the prefix needs a VERIFY frame (self_verify or only_verify)` };
  const base = { proofIndices, expiryIndex, deployIndex, verifyIndex: i };
  if (v.flags === APPROVE_SCOPE_MASK)
    return { prefix: { ...base, shape: deployIndex === null ? 'self_verify' : 'deploy + self_verify', payIndex: i, endIndex: i } };
  if (v.flags === APPROVE_EXECUTION) {
    const p = fr[i + 1];
    if (p && p.mode === MODE.VERIFY && p.flags === APPROVE_PAYMENT)
      return {
        prefix: { ...base, shape: deployIndex === null ? 'only_verify + pay' : 'deploy + only_verify + pay', payIndex: i + 1, endIndex: i + 1 },
      };
    return { reason: `frame ${i} is only_verify (flags 0x2) but frame ${i + 1} is not a pay frame (VERIFY with flags 0x1)` };
  }
  return { reason: `frame ${i} is a VERIFY frame with flags 0x${v.flags.toString(16)}; the prefix needs self_verify (0x3) or only_verify (0x2)` };
}

// ---------- evaluation ----------

const fmt = (x: bigint): string => x.toLocaleString('en-US');
const U64 = 1n << 64n;

export function evaluate(tx: FrameTx, params: EvalParams = DEFAULT_PARAMS): Evaluation {
  const rows: RuleRow[] = [];
  const add = (group: RuleGroup, id: string, title: string, anchor: string, status: RuleStatus, actual?: string, message?: string): void => {
    rows.push({ id, group, title, anchor, status, ...(actual !== undefined ? { actual } : {}), ...(message !== undefined ? { message } : {}) });
  };
  const check = (group: RuleGroup, id: string, title: string, anchor: string, ok: boolean, actual?: string, failMessage?: string): void =>
    add(group, id, title, anchor, ok ? 'pass' : 'fail', actual, ok ? undefined : failMessage);
  const firstBad = (pred: (f: Frame, i: number) => boolean): number => tx.frames.findIndex(pred);

  const fr = tx.frames;
  const gas = gasBreakdown(tx);
  const hashes = computeHashes(tx);
  const sigHash40 = 'error' in hashes ? null : hashes.sigHash40;
  const proofs = evaluateProofs(tx, sigHash40);
  const recognized = recognizePrefix(tx);
  const prefix = 'prefix' in recognized ? recognized.prefix : null;
  const fee = params.baseFeePerGas !== null ? feeBudget(tx, gas, params.baseFeePerGas, params.blobBaseFee ?? 0n) : null;

  // ---- envelope (§Constraints) ----
  check('envelope', 'nonce-keys-empty', 'nonce_keys is empty (reserved)', 'constraints', tx.nonceKeys.length === 0, `${tx.nonceKeys.length} key(s)`,
    'nonce_keys is reserved for a later fork (keyed nonces) and must be the empty list today; it is in the payload now so the encoding and signature hash never have to change.');
  check('envelope', 'nonce-range', 'nonce < 2^64 - 1', 'constraints', tx.nonce < U64 - 1n, tx.nonce.toString());
  check('envelope', 'sender-length', 'sender is 20 bytes', 'constraints', tx.sender.length === 20, `${tx.sender.length} bytes`);
  check('envelope', 'frame-count', `1 <= number of frames <= ${C.MAX_FRAMES}`, 'constraints', fr.length > 0 && fr.length <= C.MAX_FRAMES, `${fr.length} frame(s)`);
  {
    const bad = tx.blobVersionedHashes.findIndex((h) => h.length !== 32 || h[0] !== C.VERSIONED_HASH_VERSION_KZG);
    check('envelope', 'blob-hashes', 'every blob versioned hash is 32 bytes with version 0x01', 'constraints', bad === -1,
      `${tx.blobVersionedHashes.length} blob(s)`, bad === -1 ? undefined : `blob_versioned_hashes[${bad}] is ${tx.blobVersionedHashes[bad]!.length} bytes, first byte 0x${(tx.blobVersionedHashes[bad]![0] ?? 0).toString(16)}`);
    check('envelope', 'blob-count', `at most ${C.MAX_BLOBS_PER_TX} blobs per transaction (EIP-7594)`, 'blob-handling', tx.blobVersionedHashes.length <= C.MAX_BLOBS_PER_TX, `${tx.blobVersionedHashes.length}`);
  }

  // ---- frames (§Constraints, §Expiry Verifier Frame) ----
  {
    let bad = firstBad((f) => !(f.mode in MODE_NAMES));
    check('frames', 'mode-valid', 'every mode is DEFAULT, VERIFY, SENDER or PROOF', 'constraints', bad === -1, undefined, `frame ${bad} has mode ${fr[bad]?.mode}`);

    bad = firstBad((f) => f.target !== null && f.target.length !== 20);
    check('frames', 'target-length', 'every target is empty or 20 bytes', 'constraints', bad === -1, undefined, `frame ${bad} target is ${fr[bad]?.target?.length} bytes`);

    bad = firstBad((f) => f.mode !== MODE.SENDER && f.value !== 0n);
    check('frames', 'value-sender-only', 'only SENDER frames carry value', 'constraints', bad === -1, undefined,
      `frame ${bad} is ${MODE_NAMES[fr[bad]?.mode ?? -1] ?? 'invalid'} with value ${fr[bad]?.value}; value moves from tx.sender, so only a SENDER frame may carry it`);

    check('frames', 'gas-sum', 'sum of all (execution + state) limits < 2^64', 'constraints', gas.sumExecution + gas.sumState < U64, fmt(gas.sumExecution + gas.sumState));

    bad = firstBad((f) => f.mode !== MODE.PROOF && (f.flags & ~(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG)) !== 0);
    check('frames', 'flags-reserved', 'no reserved flag bits (3 and up)', 'flags', bad === -1, undefined, `frame ${bad} has flags 0x${fr[bad]?.flags.toString(16)}`);

    bad = firstBad((f) => (f.flags & APPROVE_EXECUTION) !== 0 && !targetsSender(tx, f));
    check('frames', 'exec-scope-target', 'a frame allowed to approve execution targets the sender', 'constraints', bad === -1, undefined,
      `frame ${bad} carries APPROVE_EXECUTION in its flags but targets ${fr[bad]?.target ? bytesToHex(fr[bad]!.target!) : ''}, not tx.sender: only the sender can approve its own execution`);

    bad = firstBad((f, i) => isAtomic(f) && (f.mode === MODE.VERIFY || i + 1 >= fr.length || fr[i + 1]!.mode === MODE.VERIFY));
    check('frames', 'atomic-shape', 'ATOMIC_BATCH: not on a VERIFY frame, not on the last frame, next frame not VERIFY', 'constraints', bad === -1, undefined,
      bad === -1 ? undefined : fr[bad]!.mode === MODE.VERIFY ? `frame ${bad} is a VERIFY frame with ATOMIC_BATCH_FLAG` : bad + 1 >= fr.length ? `frame ${bad} is the last frame but sets ATOMIC_BATCH_FLAG: there is no following frame to batch with` : `frame ${bad} batches with frame ${bad + 1}, which is a VERIFY frame`);

    bad = firstBad((f, i) => (isAtomic(f) || (i > 0 && isAtomic(fr[i - 1]!))) && scopeOf(f) !== 0);
    check('frames', 'atomic-no-scope', 'frames of an atomic batch carry no approval scope', 'constraints', bad === -1, undefined,
      `frame ${bad} is part of an atomic batch and has approval scope ${SCOPE_NAMES[scopeOf(fr[bad] ?? fr[0]!)]}; APPROVE is impossible inside a batch so unrolling one never has to undo an approval`);

    const expiries = fr.flatMap((f, i) => (isExpiryFrame(f) ? [i] : []));
    if (expiries.length > 0) {
      check('frames', 'expiry-single', 'at most one expiry verifier frame', 'expiry-verifier-frame', expiries.length === 1, `${expiries.length}`);
      const e = fr[expiries[0]!]!;
      const ok = e.flags === 0 && e.value === 0n && e.limits.state === 0n && e.data.length === C.EXPIRY_DATA_LENGTH;
      check('frames', 'expiry-shape', 'expiry frame: flags 0, value 0, state limit 0, 8 bytes of data', 'expiry-verifier-frame', ok,
        `flags 0x${e.flags.toString(16)}, state ${e.limits.state}, ${e.data.length} byte(s)`);
    }
  }

  // ---- approval reachability (derived from §Behavior and §APPROVE) ----
  {
    const canExec = (f: Frame): boolean => f.mode !== MODE.PROOF && (f.flags & APPROVE_EXECUTION) !== 0;
    const canPay = (f: Frame): boolean => f.mode !== MODE.PROOF && (f.flags & APPROVE_PAYMENT) !== 0;
    const firstExec = fr.findIndex(canExec);
    const payIdx = fr.findIndex((f, i) => canPay(f) && firstExec !== -1 && i >= firstExec);
    check('approval', 'payer-reachable', 'some frame is allowed to approve payment, at or after one allowed to approve execution', 'behavior', payIdx !== -1,
      payIdx === -1 ? undefined : `frame ${payIdx}`,
      fr.some(canPay)
        ? 'APPROVE(PAYMENT) reverts while sender_approved is false, and no frame at or before the payment-capable frame may approve execution: payer can never be set, and a transaction that ends with payer unset is invalid.'
        : 'no frame carries APPROVE_PAYMENT in its flags: payer can never be set, and a transaction that ends with payer unset is invalid.');
    const orphan = fr.findIndex((f, i) => f.mode === MODE.SENDER && (firstExec === -1 || firstExec > i));
    check('approval', 'sender-approved', 'every SENDER frame comes after a frame allowed to approve execution', 'behavior', orphan === -1, undefined,
      `frame ${orphan} is a SENDER frame, but no earlier frame may call APPROVE(EXECUTION): sender_approved is still false when it runs, which makes the transaction invalid.`);
  }

  // ---- proofs (§Proof Frames, §Protocol Verifiers) ----
  {
    const misplaced = firstBad((f, i) => f.mode === MODE.PROOF && i > 0 && fr[i - 1]!.mode !== MODE.PROOF);
    if (proofs.length > 0 || misplaced !== -1) {
      check('proofs', 'proofs-lead', 'proof frames lead the frame list', 'constraints', misplaced === -1, `${proofs.length} proof frame(s)`,
        `frame ${misplaced} is a PROOF frame after a non-proof frame: every claim must be settled before any other frame executes.`);
      const badShape = firstBad((f) => f.mode === MODE.PROOF && (f.flags !== 0 || f.limits.state !== 0n));
      check('proofs', 'proof-zero-fields', "a proof frame's flags and state limit are zero", 'constraints', badShape === -1, undefined,
        `frame ${badShape}: flags 0x${fr[badShape]?.flags.toString(16)}, limits.state ${fr[badShape]?.limits.state}`);
    }
    for (const p of proofs) {
      const i = p.frameIndex;
      const name = p.kind === 'secp256k1' ? 'SECP256K1_VERIFIER' : p.kind === 'leansphincs' ? 'LEANSPHINCS_VERIFIER' : `contract ${bytesToHex(p.verifier)}`;
      if (!p.claim) {
        add('proofs', `claim-${i}`, `frame ${i}: claim is well-formed`, 'proof-frames', 'fail', undefined,
          `${p.claimError}. data = k (1 byte) || m (1 byte) || key (k bytes) || msg (m bytes) || proof, with k and m in 32..64 and a non-zero key. A transaction with a malformed claim has no signature hash at all.`);
        continue;
      }
      add('proofs', `claim-${i}`, `frame ${i}: claim is well-formed`, 'proof-frames', 'pass',
        `k=${p.claim.k} m=${p.claim.m} proof=${p.claim.proof.length}B`);
      const minGas = protocolVerifierMinGas(p.kind);
      if (minGas !== null)
        check('proofs', `proof-gas-${i}`, `frame ${i}: execution limit covers the verifier`, 'protocol-verifiers', fr[i]!.limits.execution >= minGas,
          `${fmt(fr[i]!.limits.execution)} of ${fmt(minGas)}`,
          `${name} costs ${fmt(minGas - C.WARM_ACCESS_COST)} gas after the ${C.WARM_ACCESS_COST}-gas warm entry access; with less remaining the claim fails without verification. A proof frame is charged its full limit whatever happens, so the exact minimum is the right budget.`);
      const title = `frame ${i}: claim holds under ${name}`;
      if (p.status === 'holds') add('proofs', `proof-${i}`, title, 'protocol-verifiers', 'pass', p.recovered ? `signer ${p.recovered}` : undefined);
      else if (p.status === 'fails') {
        const failing = p.checks.find((c) => !c.ok);
        add('proofs', `proof-${i}`, title, 'protocol-verifiers', 'fail', undefined,
          failing ? `${failing.label}${failing.detail ? ` (${failing.detail})` : ''}. A claim that does not hold makes the whole transaction invalid.` : 'the claim does not hold');
      } else if (p.status === 'unverified')
        add('proofs', `proof-${i}`, title, 'protocol-verifiers', 'unverified', 'shape ok',
          'The input has the right shape (36-byte key, 32-byte msg, 5,646-byte signature). leanSPHINCS verification is a pure function of these bytes, but it is not implemented in this tool, so no verdict is given.');
      else
        add('proofs', `proof-${i}`, title, 'proof-frames', 'stateful', undefined,
          `A node calls the contract at ${bytesToHex(p.verifier)} in the pure context with calldata = resolved claim || proof (${(p.resolvedClaim?.length ?? 0) + p.claim.proof.length} bytes). The claim holds iff the call succeeds. It reads no state, but it needs that contract's code; paste it into the bytecode scan to check it against the pure-context restrictions.`);
    }
  }

  // ---- gas (§Gas Accounting) ----
  check('gas', 'tx-gas-cap', `max(intrinsic + sum execution, calldata floor) <= ${fmt(C.TX_MAX_GAS_LIMIT)} (EIP-7825)`, 'constraints', gas.withinTxMaxGas, fmt(gas.executionCapTerm));
  if (fee)
    check('gas', 'fee-covers', 'max_fee >= required_max_fee at the given base fees', 'fee-budget', fee.covered, `${fmt(tx.maxFee)} of ${fmt(fee.requiredMaxFee)} wei`,
      `required_max_fee = max_gas (${fmt(gas.maxGas)}) x base fee + blob_gas (${fmt(gas.blobGas)}) x blob base fee = ${fmt(fee.requiredMaxFee)} wei. max_fee is one budget for execution, state and blob gas; below this the transaction is invalid in that block.`);

  // ---- mempool (§Mempool) ----
  if (prefix) {
    add('mempool', 'prefix-shape', 'validation prefix is one of the four recognized shapes', 'public-mempool-recognized-validation-prefixes', 'pass', prefix.shape);
    const idx = Array.from({ length: prefix.endIndex + 1 }, (_, i) => i);
    const exec = idx.reduce((s, i) => s + fr[i]!.limits.execution, 0n);
    const state = idx.reduce((s, i) => s + fr[i]!.limits.state, 0n);
    check('mempool', 'max-verify-gas', 'sum of execution limits across the prefix (proof frames included) <= MAX_VERIFY_GAS', 'structural-rules', exec <= params.maxVerifyGas,
      `${fmt(exec)} of ${fmt(params.maxVerifyGas)}`,
      'The prefix is what a node simulates for free before admission, so its declared work is capped. Intrinsic gas, including the cost of proof bytes, is not part of any limit and does not count.');
    check('mempool', 'max-verify-state-gas', 'sum of state limits across the prefix <= MAX_VERIFY_STATE_GAS', 'structural-rules', state <= C.MAX_VERIFY_STATE_GAS,
      `${fmt(state)} of ${fmt(C.MAX_VERIFY_STATE_GAS)}`);
    const late = fr.findIndex((f, i) => i > prefix.endIndex && f.mode === MODE.VERIFY);
    check('mempool', 'no-verify-after', 'no VERIFY frame after the prefix', 'structural-rules', late === -1, undefined,
      `frame ${late} is a VERIFY frame in the execution body: if it reverted, a transaction that already paid would become invalid${late !== -1 && isExpiryFrame(fr[late]!) ? '. An expiry_verify frame may only appear as the first frame after the proof frames' : ''}.`);
  } else {
    add('mempool', 'prefix-shape', 'validation prefix is one of the four recognized shapes', 'public-mempool-recognized-validation-prefixes', 'fail', undefined,
      `${'reason' in recognized ? recognized.reason : ''}. Recognized: [self_verify], [deploy, self_verify], [only_verify, pay], [deploy, only_verify, pay], each after any number of proof frames and an optional expiry_verify frame. Anything else can still be valid, but only reaches a block through a private mempool or a builder.`);
  }

  // ---- stateful: what a node looks up ----
  const sender = tx.sender.length === 20 ? bytesToHex(tx.sender) : 'tx.sender';
  add('stateful', 'chain-id', 'chain_id equals the chain', 'behavior', 'stateful', tx.chainId.toString(), `a node compares tx.chain_id (${tx.chainId}) with CHAINID.`);
  add('stateful', 'nonce', 'nonce equals the sender account nonce', 'behavior', 'stateful', tx.nonce.toString(),
    `a node requires state[${sender}].nonce == ${tx.nonce}. The nonce is incremented by APPROVE when payment is approved, not at the start of the transaction.`);
  if (!fee)
    add('stateful', 'fee-covers', 'max_fee covers the worst case at the block base fees', 'fee-budget', 'stateful', `max_fee ${fmt(tx.maxFee)} wei`,
      `needs the including block's base fees: required_max_fee = ${fmt(gas.maxGas)} x base_fee_per_gas + ${fmt(gas.blobGas)} x blob_base_fee must not exceed max_fee. Break-even base fee with no blob fee: ${fmt(gas.maxGas === 0n ? 0n : tx.maxFee / gas.maxGas)} wei per gas. Enter base fees at the top to get a verdict.`);
  add('stateful', 'payer-balance', 'the payer can afford max_cost', 'approve-instruction-0xaa', 'stateful', fee ? `max_cost ${fmt(fee.maxCost)} wei` : `at most ${fmt(tx.maxFee)} wei`,
    'APPROVE(PAYMENT) reverts unless the approving frame\'s resolved target holds max_cost, which it collects up front and refunds from at settlement. max_cost never exceeds max_fee.');

  for (const [i, f] of fr.entries()) {
    if (f.mode !== MODE.VERIFY) continue;
    if (isExpiryFrame(f)) {
      const deadline = f.data.length === 8 ? bytesToBigint(f.data) : null;
      const when = deadline !== null && deadline < 8_640_000_000_000n ? new Date(Number(deadline) * 1000).toISOString() : null;
      add('stateful', `expiry-${i}`, `frame ${i}: block timestamp is at or before the expiry deadline`, 'expiry-verifier-frame', 'stateful',
        deadline !== null ? `deadline ${deadline}${when ? ` (${when})` : ''}` : undefined,
        `the frame calls the expiry verifier contract at ${C.EXPIRY_VERIFIER}, which reverts unless block.timestamp <= deadline. It also depends on that contract being deployed: it is an ordinary contract, not installed by the fork.`);
      continue;
    }
    const target = resolvedTarget(tx, f);
    const scope = scopeOf(f);
    let defaultCode: string;
    if ('error' in hashes) defaultCode = 'the transaction has no signature hash, so the default code cannot find a claim';
    else if (scope === 0) defaultCode = 'the default code would revert: the frame has no approval scope';
    else if (f.data.length !== 0) defaultCode = 'the default code would revert: frame data is not empty';
    else {
      const hit = findClaim(proofs, SECP256K1_VERIFIER, defaultCodeClaim(target, hashes.sigHash));
      defaultCode = hit
        ? hit.status === 'holds'
          ? `the default code would call APPROVE(${SCOPE_NAMES[scope]}): proof frame ${hit.frameIndex} proves the secp256k1 claim of ${bytesToHex(target)} over the signature hash`
          : `the default code looks for the claim of proof frame ${hit.frameIndex}, which does not hold`
        : `the default code would revert: no proof frame proves the claim 0x2020 || leftpad32(${bytesToHex(target)}) || sig_hash under SECP256K1_VERIFIER`;
    }
    add('stateful', `verify-${i}`, `frame ${i}: VERIFY frame succeeds${scope ? ` and calls APPROVE(${SCOPE_NAMES[scope]})` : ''}`, 'behavior', 'stateful', undefined,
      `a node runs the code at ${bytesToHex(target)} as a STATICCALL; a revert or exceptional halt makes the transaction invalid. If that account has no code, ${defaultCode}.`);
  }

  for (const [i, f] of fr.entries()) {
    if (!isSetDelegateFrame(tx, f)) continue;
    const lenOk = f.data.length === C.SET_DELEGATE_DATA_LENGTH;
    const delegateOk = lenOk && !f.data.subarray(4).every((b) => b === 0);
    const claimOk = !('error' in hashes) && findClaim(proofs, SECP256K1_VERIFIER, defaultCodeClaim(tx.sender, hashes.sigHash))?.status === 'holds';
    add('stateful', `set-delegate-${i}`, `frame ${i}: set-delegate operation, if the sender has no code`, 'set-delegate-operation', 'stateful',
      lenOk && delegateOk && claimOk ? 'would write the delegation' : 'would revert',
      `data starts with SET_DELEGATE_SELECTOR and targets the sender. If the sender has no code, the default code writes the ECDSA-disabled delegation 0xef0101 || delegate, permanently. Static preconditions: data is 24 bytes (${lenOk ? 'yes' : 'no'}), delegate is non-zero (${delegateOk ? 'yes' : 'no'}), the sender's secp256k1 claim over the signature hash is proven (${claimOk ? 'yes' : 'no'}). It charges ${fmt(C.SETSELFDELEGATE_WRITE_GAS)} execution gas and ${fmt(C.STATE_BYTES_PER_AUTH_BASE * C.CPSB)} state gas. If the sender already has code, this is an ordinary call to it.`);
  }

  if (prefix) {
    if (prefix.deployIndex !== null)
      add('stateful', 'deploy-installs', `frame ${prefix.deployIndex}: the deploy frame installs code at the sender`, 'validation-trace-rules', 'stateful', undefined,
        `mempool rule: the frame must leave non-empty code at ${sender} and may only write state there. It runs before the sender is authenticated, so anyone can front-run it; its calldata must be safe for anyone to submit.`);
    const pay = fr[prefix.payIndex]!;
    if (prefix.payIndex !== prefix.verifyIndex && !targetsSender(tx, pay))
      add('stateful', 'paymaster', `frame ${prefix.payIndex}: paymaster reservation`, 'paymasters', 'stateful', `reserve ${fmt(tx.maxFee)} wei`,
        `mempool rule: the node checks whether ${bytesToHex(resolvedTarget(tx, pay))} is a canonical paymaster instance (runtime code and pay helper match the templates) and reserves max_fee against its balance; any other paymaster may back at most ${C.MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER} pending transaction.`);
    add('stateful', 'trace-rules', 'validation trace obeys the public-mempool rules', 'validation-trace-rules', 'stateful', undefined,
      "mempool rule: a node simulates the prefix and rejects on a banned opcode, a state write outside the deploy frame, a storage read outside the sender, or a call to an account that is neither an existing non-delegated contract nor a precompile. The bytecode scan tab flags candidates statically.");
  }
  if (tx.blobVersionedHashes.length > 0)
    add('stateful', 'blob-sidecar', 'blob sidecar matches the versioned hashes', 'blob-handling', 'stateful', `${tx.blobVersionedHashes.length} blob(s)`,
      'in gossip the transaction is wrapped with its blobs, commitments and cell proofs (EIP-7594); the node checks them against blob_versioned_hashes. Blob gas is paid out of max_fee at the blob base fee.');

  const consensus: RuleGroup[] = ['envelope', 'frames', 'approval', 'proofs', 'gas'];
  const invalid = rows.some((r) => r.status === 'fail' && consensus.includes(r.group));
  return {
    params,
    rows,
    gas,
    fee,
    hashes,
    proofs,
    prefix,
    prefixReason: 'reason' in recognized ? recognized.reason : null,
    invalid,
    mempoolIneligible: !invalid && rows.some((r) => r.status === 'fail' && r.group === 'mempool'),
  };
}
