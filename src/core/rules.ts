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
import { bytesEqual, bytesToBigint, bytesToHex, concatBytes, hexToBytes } from './bytes';
import { resolvedTarget, type Frame, type FrameTx } from './frametx';
import { feeBudget, gasBreakdown, type FeeBudget, type GasBreakdown } from './gas';
import { computeHashes, keccak256, type Hashes } from './hashes';
import {
  APPROVE_EXECUTION,
  APPROVE_PAYMENT,
  APPROVE_SCOPE_MASK,
  ATOMIC_BATCH_FLAG,
  CONSTANTS as C,
  ELIDED_FLAG,
  MODE,
  MODE_NAMES,
  SCOPE_NAMES,
} from './specs';
import { codelessAccountKey, evaluateProofs, EXPIRY_VERIFIER, protocolVerifierMinGas, provesKey, verifierKind, type ProofVerdict } from './verifiers';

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

/**
 * The one validation prefix the public mempool admits (§Structural Rules):
 * proof frames, an optional expiry verifier frame, an optional deploy frame
 * that creates tx.sender, then one VERIFY frame in which the sender approves
 * both execution and payment.
 */
export interface ValidationPrefix {
  proofIndices: number[];
  expiryIndex: number | null;
  /** the deploy frame: a DEFAULT frame calling the EIP-7997 factory to create tx.sender */
  deployIndex: number | null;
  /** the sender's VERIFY frame with flags 0x3: it sets sender_approved and payer */
  verifyIndex: number;
  /** last frame of the prefix (the sender's VERIFY frame); frames after it are the execution body */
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
  /** why the frames do not start with the admitted prefix */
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

const FACTORY = hexToBytes(C.FACTORY_ADDRESS);

/** The address the EIP-7997 factory creates from data = salt (32 bytes) || initcode, or null if data is too short. */
export function deployedAddress(data: Uint8Array): Uint8Array | null {
  if (data.length < 32) return null;
  return keccak256(concatBytes(new Uint8Array([0xff]), FACTORY, data.subarray(0, 32), keccak256(data.subarray(32)))).subarray(12);
}

/**
 * Why a frame is not a deploy frame (§Structural Rules), or null if it is one:
 * a DEFAULT frame with zero flags targeting the EIP-7997 factory, whose
 * salt || initcode creates tx.sender.
 */
export function deployFrameProblem(tx: FrameTx, f: Frame): string | null {
  if (f.mode !== MODE.DEFAULT) return 'it is not a DEFAULT frame';
  if (f.target === null || !bytesEqual(f.target, FACTORY)) return `it does not target the EIP-7997 factory at ${C.FACTORY_ADDRESS}`;
  if (f.flags !== 0) return `its flags are 0x${f.flags.toString(16)}, not zero`;
  const created = deployedAddress(f.data);
  if (!created) return 'its data is shorter than a 32-byte salt';
  if (!bytesEqual(created, tx.sender)) return `its salt and initcode create ${bytesToHex(created)}, not tx.sender`;
  return null;
}
export const isDeployFrame = (tx: FrameTx, f: Frame): boolean => deployFrameProblem(tx, f) === null;

export type DefaultCodeOp = 'set-delegate' | 'set-key' | 'vouch';
const OP_BY_SELECTOR: Record<number, DefaultCodeOp> = {
  [C.SET_DELEGATE_SELECTOR]: 'set-delegate',
  [C.SET_KEY_SELECTOR]: 'set-key',
  [C.VOUCH_SELECTOR]: 'vouch',
};

/**
 * The default-code operation a frame selects (§Default code): a SENDER frame
 * to tx.sender whose data starts with a 1-byte selector. It only happens if
 * the sender runs the default code; with any other code it is a plain call.
 */
export function defaultCodeOp(tx: FrameTx, f: Frame): DefaultCodeOp | null {
  if (f.mode !== MODE.SENDER || !targetsSender(tx, f) || f.data.length < 1) return null;
  return OP_BY_SELECTOR[f.data[0]!] ?? null;
}

/** A short name for what a frame is for, from its static fields. */
export function frameSpecies(tx: FrameTx, f: Frame): string {
  if (f.mode === MODE.PROOF) return 'proof';
  if (isExpiryFrame(f)) return 'expiry verifier';
  if (f.mode === MODE.VERIFY) return ['verify (no scope)', 'approves payment', 'approves execution', 'approves execution + payment'][scopeOf(f)]!;
  if (f.mode === MODE.SENDER) return defaultCodeOp(tx, f) ?? 'call as sender';
  if (f.mode === MODE.DEFAULT) return isDeployFrame(tx, f) ? 'deploy' : 'call';
  return 'invalid mode';
}

// ---------- prefix recognition (§Mempool, Structural Rules) ----------

export function recognizePrefix(tx: FrameTx): { prefix: ValidationPrefix } | { reason: string } {
  const fr = tx.frames;
  let i = 0;
  const proofIndices: number[] = [];
  while (i < fr.length && fr[i]!.mode === MODE.PROOF) proofIndices.push(i++);
  let expiryIndex: number | null = null;
  if (i < fr.length && isExpiryFrame(fr[i]!)) expiryIndex = i++;
  let deployIndex: number | null = null;
  if (i < fr.length && fr[i]!.mode === MODE.DEFAULT) {
    const problem = deployFrameProblem(tx, fr[i]!);
    if (problem)
      return { reason: `frame ${i} is a DEFAULT frame before the sender has approved, and not a deploy frame: ${problem}. Only a frame in which the sender creates its own account through the EIP-7997 factory is admitted there` };
    deployIndex = i++;
  }
  const v = fr[i];
  if (!v) return { reason: 'there is no frame left after the proof / expiry / deploy frames for the sender to approve in' };
  if (v.mode === MODE.DEFAULT) return { reason: `frame ${i} is a second DEFAULT frame before the sender has approved` };
  if (v.mode !== MODE.VERIFY)
    return { reason: `frame ${i} is ${MODE_NAMES[v.mode] ?? 'an invalid mode'} where the prefix needs the sender's VERIFY frame` };
  if (isExpiryFrame(v)) return { reason: `frame ${i} is a second expiry verifier frame` };
  if (v.flags === APPROVE_EXECUTION)
    return { reason: `frame ${i} lets the sender approve execution only (flags 0x2): a separate payment approval, such as a sponsor's, is not admitted` };
  if (v.flags !== APPROVE_SCOPE_MASK)
    return { reason: `frame ${i} is a VERIFY frame with flags 0x${v.flags.toString(16)}; the sender must approve execution and payment in one frame (flags 0x3)` };
  if (!targetsSender(tx, v)) return { reason: `frame ${i} has flags 0x3 but does not target tx.sender` };
  return { prefix: { proofIndices, expiryIndex, deployIndex, verifyIndex: i, endIndex: i } };
}

// ---------- evaluation ----------

const fmt = (x: bigint): string => x.toLocaleString('en-US');
const U64 = 1n << 64n;
const U128 = 1n << 128n;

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
  check('envelope', 'fee-range', 'max_fee and max_priority_fee_per_gas < 2^128', 'constraints', tx.maxFee < U128 && tx.maxPriorityFeePerGas < U128);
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

    bad = firstBad((f) => f.mode !== MODE.PROOF && (f.flags & ~(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG)) !== 0);
    check('frames', 'flags-reserved', 'no reserved flag bits (3 and up, ELIDED_FLAG 0x40 included)', 'flags', bad === -1, undefined,
      `frame ${bad} has flags 0x${fr[bad]?.flags.toString(16)}${bad !== -1 && fr[bad]!.flags & ELIDED_FLAG ? '. Bit 6 is ELIDED_FLAG: it marks an elided proof frame in the signature-hash preimage and is valid in no transaction' : ''}`);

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
        `frame ${badShape}: flags 0x${fr[badShape]?.flags.toString(16)}, limits.state ${fr[badShape]?.limits.state}${badShape !== -1 && fr[badShape]!.flags & ELIDED_FLAG ? '. 0x40 is ELIDED_FLAG: it exists only in the signature-hash preimage, where it marks a proof replaced by its length. A transaction that sets it is invalid, so the preimage can never be replayed as a transaction' : ''}`);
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
          `The input has the right shape (${C.LEANSPHINCS_KEY_LENGTH}-byte key, ${C.LEANSPHINCS_MSG_LENGTH}-byte msg, ${fmt(BigInt(C.LEANSPHINCS_PROOF_LENGTH))}-byte signature). leanSPHINCS verification is a pure function of these bytes, but it is not implemented in this tool, so no verdict is given.`);
      else
        add('proofs', `proof-${i}`, title, 'proof-frames', 'stateful', undefined,
          `A node calls the contract at ${bytesToHex(p.verifier)} in the pure context with calldata = resolved claim || proof (${(p.resolvedClaim?.length ?? 0) + p.claim.proof.length} bytes). The claim holds iff the call succeeds. It reads no state, but it needs that contract's code; paste it into the bytecode scan to check it against the pure-context restrictions.`);
    }
  }

  // ---- gas (§Gas Accounting) ----
  check('gas', 'tx-gas-cap', `max(intrinsic + sum execution, calldata floor) <= ${fmt(C.TX_MAX_GAS_LIMIT)} (EIP-7825)`, 'constraints', gas.withinTxMaxGas, fmt(gas.executionCapTerm));
  check('gas', 'tx-total-gas-cap', `max_gas <= ${fmt(C.TX_MAX_TOTAL_GAS_LIMIT)} (EIP-8037)`, 'constraints', gas.withinTxMaxTotalGas, fmt(gas.maxGas),
    'max_gas is the total gas limit, execution and state together. State gas is outside the EIP-7825 cap, so this second cap bounds it.');
  if (fee)
    check('gas', 'fee-covers', 'max_fee >= required_max_fee at the given base fees', 'fee-budget', fee.covered, `${fmt(tx.maxFee)} of ${fmt(fee.requiredMaxFee)} wei`,
      `required_max_fee = max_gas (${fmt(gas.maxGas)}) x base fee + blob_gas (${fmt(gas.blobGas)}) x blob base fee = ${fmt(fee.requiredMaxFee)} wei. max_fee is one budget for execution, state and blob gas; below this the transaction is invalid in that block.`);

  // ---- mempool (§Mempool) ----
  const SHAPE_TITLE = "prefix is proof frames, an optional expiry frame, an optional deploy frame, then the sender's VERIFY frame (flags 0x3)";
  if (prefix) {
    add('mempool', 'prefix-shape', SHAPE_TITLE, 'structural-rules', 'pass',
      `${prefix.proofIndices.length} proof(s)${prefix.expiryIndex !== null ? ' + expiry' : ''}${prefix.deployIndex !== null ? ' + deploy' : ''} + frame ${prefix.verifyIndex}`);
  } else {
    add('mempool', 'prefix-shape', SHAPE_TITLE, 'structural-rules', 'fail', undefined,
      `${'reason' in recognized ? recognized.reason : ''}. The public mempool admits only transactions in which the sender approves both execution and payment in one frame, with no separate payer; the only deployment admitted before approval is the sender creating its own account. Anything else can still be valid, but only reaches a block through a local or private mempool, or a builder.`);
  }
  if (proofs.length > 0) {
    const foreign = proofs.find((p) => p.kind === 'contract');
    check('mempool', 'proof-verifiers', 'every proof frame targets a protocol verifier', 'structural-rules', !foreign, undefined,
      `frame ${foreign?.frameIndex} targets a contract verifier. A node checks protocol-verifier proofs before it reads any account state; a contract verifier would have to be loaded and run first.`);
  }
  if (prefix) {
    const idx = Array.from({ length: prefix.endIndex + 1 }, (_, i) => i);
    const exec = idx.reduce((s, i) => s + fr[i]!.limits.execution, 0n);
    const state = idx.reduce((s, i) => s + fr[i]!.limits.state, 0n);
    check('mempool', 'max-verify-gas', 'sum of execution limits across the prefix (proof, expiry and deploy frames included) <= MAX_VERIFY_GAS', 'structural-rules', exec <= params.maxVerifyGas,
      `${fmt(exec)} of ${fmt(params.maxVerifyGas)}`,
      'The prefix is what a node simulates for free before admission, so its declared work is capped. Intrinsic gas, including the cost of frame data, does not count.');
    check('mempool', 'max-verify-state-gas', 'sum of state limits across the prefix <= MAX_VERIFY_STATE_GAS', 'structural-rules', state <= C.MAX_VERIFY_STATE_GAS,
      `${fmt(state)} of ${fmt(C.MAX_VERIFY_STATE_GAS)}`);
    if (prefix.deployIndex !== null)
      check('mempool', 'deploy-nonce', 'with a deploy frame, nonce is zero', 'validation-prefix', tx.nonce === 0n, tx.nonce.toString(),
        'The deploy frame creates tx.sender, so this is the first transaction of an account that does not exist yet: its nonce is zero.');
    const late = fr.findIndex((f, i) => i > prefix.endIndex && f.mode === MODE.VERIFY);
    check('mempool', 'no-verify-after', 'no VERIFY frame after the prefix', 'structural-rules', late === -1, undefined,
      `frame ${late} is a VERIFY frame in the execution body: if it reverted, a transaction that already paid would become invalid${late !== -1 && isExpiryFrame(fr[late]!) ? '. An expiry verifier frame belongs between the proof frames and the sender\'s VERIFY frame' : ''}.`);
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
        `the frame calls the expiry verifier contract at ${C.EXPIRY_VERIFIER}, which reverts unless block.timestamp <= deadline. It also depends on that contract being deployed: it is an ordinary contract, not installed by the fork. A public-mempool node also requires the code there to match the canonical runtime code, and drops the transaction once the head timestamp passes the deadline.`);
      continue;
    }
    const target = resolvedTarget(tx, f);
    const scope = scopeOf(f);
    let defaultCode: string;
    if ('error' in hashes) defaultCode = 'the transaction has no signature hash, so the default code cannot find a claim';
    else if (scope === 0) defaultCode = 'the default code would revert: the frame has no approval scope';
    else if (f.data.length !== 0) defaultCode = 'the default code would revert: frame data is not empty';
    else {
      const k = codelessAccountKey(target);
      const hit = provesKey(proofs, k.verifier, k.key, hashes.sigHash40);
      defaultCode = hit
        ? hit.status === 'holds'
          ? `the default code would call APPROVE(${SCOPE_NAMES[scope]}): proof frame ${hit.frameIndex} proves the secp256k1 claim of ${bytesToHex(target)} over the signature hash`
          : `the default code looks for the claim of proof frame ${hit.frameIndex}, which does not hold`
        : `the default code would revert: no proof frame proves the key leftpad32(${bytesToHex(target)}) over the signature hash under SECP256K1_VERIFIER`;
    }
    add('stateful', `verify-${i}`, `frame ${i}: VERIFY frame succeeds${scope ? ` and calls APPROVE(${SCOPE_NAMES[scope]})` : ''}`, 'behavior', 'stateful', undefined,
      `a node runs the code at ${bytesToHex(target)} as a STATICCALL; a revert or exceptional halt makes the transaction invalid. If that account has no code, ${defaultCode}. If it is a keyed account (code 0xef0101 || DEFAULT_ACCOUNT), the default code runs too, but tests the verifier and key stored at KEY_SLOT instead of the address.`);
  }

  // ---- default-code operations (§Default code): what they do depends on the sender's code ----
  {
    const yn = (b: boolean): string => (b ? 'yes' : 'no');
    const wide = 'error' in hashes ? null : hashes.sigHash40;
    const own = codelessAccountKey(tx.sender);
    const ownProof = wide ? provesKey(proofs, own.verifier, own.key, wide) : null;
    const ownOk = ownProof?.status === 'holds';
    const KEY_RULE = `The transaction must prove the sender's key: for an account without code, its secp256k1 claim over the signature hash (proven here: ${yn(ownOk)}); for a keyed account, the verifier and key in its storage, which only a node can read.`;
    const OTHER = 'If the sender has code other than the default-code delegation, this frame is an ordinary call to it.';
    const indicatorGas = `${fmt(C.SETSELFDELEGATE_WRITE_GAS)} execution gas, plus ${fmt(C.STATE_BYTES_PER_AUTH_BASE * C.CPSB)} state gas if the sender had no code`;
    for (const [i, f] of fr.entries()) {
      const op = defaultCodeOp(tx, f);
      if (op === 'set-delegate') {
        const lenOk = f.data.length === C.SET_DELEGATE_DATA_LENGTH;
        const delegate = f.data.subarray(1);
        const delegateOk = lenOk && !delegate.every((b) => b === 0) && bytesToHex(delegate) !== C.DEFAULT_ACCOUNT;
        add('stateful', `set-delegate-${i}`, `frame ${i}: set-delegate operation, if the sender runs the default code`, 'set-delegate-operation', 'stateful',
          lenOk && delegateOk ? (ownOk ? 'would write the delegation' : 'needs the key of a keyed account') : 'would revert',
          `data starts with SET_DELEGATE_SELECTOR (0x00) and targets the sender. The default code then writes the ECDSA-disabled delegation 0xef0101 || delegate: the account moves to that wallet. Static preconditions: data is ${C.SET_DELEGATE_DATA_LENGTH} bytes (${yn(lenOk)}), delegate is neither zero nor DEFAULT_ACCOUNT (${yn(delegateOk)}). ${KEY_RULE} It charges ${indicatorGas}. ${OTHER}`);
      } else if (op === 'set-key') {
        const lenOk = f.data.length >= C.SET_KEY_DATA_MIN_LENGTH && f.data.length <= C.SET_KEY_DATA_MAX_LENGTH;
        const verifier = f.data.subarray(1, 21);
        const key = f.data.subarray(21);
        const kind = verifier.length === 20 ? verifierKind(verifier) : 'contract';
        const name = kind === 'secp256k1' ? 'SECP256K1_VERIFIER' : kind === 'leansphincs' ? 'LEANSPHINCS_VERIFIER' : `the verifier ${bytesToHex(verifier)}`;
        const newProof = lenOk && wide ? provesKey(proofs, verifier, key, wide) : null;
        const proven = !newProof ? 'no' : newProof.status === 'holds' ? `yes, frame ${newProof.frameIndex}` : newProof.status === 'fails' ? `no, the claim of frame ${newProof.frameIndex} does not hold` : `claim present in frame ${newProof.frameIndex}, not verified here`;
        const words = key.length <= 43 ? 2 : 3;
        add('stateful', `set-key-${i}`, `frame ${i}: set-key operation, if the sender runs the default code`, 'set-key-operation', 'stateful',
          lenOk && newProof && newProof.status !== 'fails' ? (ownOk ? 'would store the key' : 'needs the key of a keyed account') : 'would revert',
          `data starts with SET_KEY_SELECTOR (0x01) and targets the sender. The default code then stores verifier || len(key) || key in ${words} words at KEY_SLOT and, for an account without code, writes 0xef0101 || DEFAULT_ACCOUNT: the ECDSA key is off for good and the account answers to the stored key alone. Static preconditions: data is ${C.SET_KEY_DATA_MIN_LENGTH} to ${C.SET_KEY_DATA_MAX_LENGTH} bytes (${yn(lenOk)}), the transaction proves the new ${key.length}-byte key under ${name} (${proven}). ${KEY_RULE} It charges ${indicatorGas} when it first writes the indicator, then one SSTORE per word. ${OTHER}`);
      } else if (op === 'vouch') {
        const lenOk = f.data.length === C.VOUCH_DATA_LENGTH;
        add('stateful', `vouch-${i}`, `frame ${i}: vouch operation, if the sender runs the default code`, 'vouch-operation', 'stateful',
          lenOk ? (ownOk ? 'would write the vouch' : 'needs the key of a keyed account') : 'would revert',
          `data starts with VOUCH_SELECTOR (0x02) and targets the sender. The default code then sets the sender's EIP-8565 vouch storage at key (data bytes 1..33) to value (bytes 33..65), so that ecRecover accepts one signature of this ECDSA-disabled account in later frames of the transaction. A zero value clears the vouch; an uncleared one lasts to the end of the transaction. Static precondition: data is ${C.VOUCH_DATA_LENGTH} bytes (${yn(lenOk)}). ${KEY_RULE} It charges ${fmt(C.VOUCH_GAS)} execution gas and no state gas. ${OTHER}`);
      }
    }
  }

  if (prefix && prefix.deployIndex !== null) {
    const d = prefix.deployIndex;
    add('stateful', `deploy-${d}`, `frame ${d}: the deploy frame creates the sender`, 'validation-prefix', 'stateful', `creates ${sender}`,
      `mempool rule: a node requires that tx.sender has no code and that the code at FACTORY_ADDRESS (${C.FACTORY_ADDRESS}) is the runtime code EIP-7997 specifies. The frame must succeed. It can install contract code, the default-code delegation of a keyed account or an EIP-7851 delegation, but not an EIP-7702 delegation. The initcode follows the trace rules of the sender's VERIFY frame, except that it is not static: it may write the storage of tx.sender and execute SETSELFDELEGATE. It must not execute CREATE, CREATE2 or SELFDESTRUCT. Anyone can create the account first; that sets its nonce to 1 and invalidates this transaction, which is then sent again without the deploy frame.`);
  }
  if (prefix) {
    add('stateful', 'trace-rules', "the sender's VERIFY frame obeys the public-mempool trace rules", 'validation-prefix', 'stateful', undefined,
      "mempool rule: a node simulates the prefix against the current head and stops once payer == tx.sender, without running the body. It rejects if the sender's VERIFY frame reads storage outside tx.sender, executes BALANCE, SELFBALANCE or EXTCODE*, reads the block or the fee market, makes any call other than a STATICCALL to a pure-context precompile, uses GAS other than right before such a call, or reads FRAMEPARAM_EXECUTION_GAS_USED. The sender may run the default code, its own code, or a delegation to an existing, non-delegated contract. The bytecode scan flags candidates statically.");
    add('stateful', 'sender-balance', "the sender's balance covers max_fee", 'validation-prefix', 'stateful', `${fmt(tx.maxFee)} wei`,
      `mempool rule: the sender is the payer, so one balance check is enough: state[${sender}].balance >= max_fee, the upper bound of max_cost across blocks.`);
    add('stateful', 'pending-slot', 'at most one pending frame transaction per sender', 'replacement-and-eviction', 'stateful', undefined,
      'mempool rule: a node keeps one pending frame transaction per sender. A replacement needs the same nonce and should raise both max_fee and max_priority_fee_per_gas by the node\'s increment (10% by default). An arrival with the transaction hash of an already validated transaction is dropped; peers request and track variants by payload hash.');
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
