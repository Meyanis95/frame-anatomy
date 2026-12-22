/**
 * EIP-8141 gas arithmetic, §Gas Accounting. Everything in `gasBreakdown` is a
 * pure function of the transaction bytes; `feeBudget` additionally needs the
 * including block's two base fees.
 */
import { bytesEqual, bytesToHex } from './bytes';
import { encodeFrame, tryParseClaim, type Frame, type FrameTx } from './frametx';
import { CONSTANTS as C, MODE } from './specs';

/** `tokens_in`: zero bytes count 1, non-zero bytes 4. */
export function tokensIn(data: Uint8Array): bigint {
  let zero = 0;
  for (const b of data) if (b === 0) zero++;
  return BigInt(zero) + BigInt(data.length - zero) * 4n;
}

/** `floor_tokens_in`: every byte counts 4. */
export function floorTokensIn(data: Uint8Array): bigint {
  return BigInt(data.length) * 4n;
}

/**
 * `frame_data_tokens`: a proof is elided from the signature hash, so it is
 * priced by length alone (as if all non-zero); everything else is weighted.
 */
export function frameDataTokens(f: Frame): bigint {
  if (f.mode === MODE.PROOF) {
    const c = tryParseClaim(f.data);
    if (!('error' in c)) return tokensIn(f.data.subarray(0, c.length)) + floorTokensIn(c.proof);
  }
  return tokensIn(f.data);
}

/** `value_cost`: TX_VALUE_COST for a frame moving value to a target other than the sender. */
export function valueCost(tx: FrameTx, f: Frame): bigint {
  return f.value > 0n && f.target !== null && !bytesEqual(f.target, tx.sender) ? C.TX_VALUE_COST : 0n;
}

/**
 * The proof bytes the floor prices at PROOF_FLOOR_GAS_PER_BYTE: the proof of a
 * proof frame whose `target` is a protocol verifier this EIP defines. Such a
 * verifier accepts one length and only a valid proof, so the bytes cannot
 * carry arbitrary data. A contract verifier's proof stays at the full rate.
 */
export function floorProofBytes(f: Frame): number {
  if (f.mode !== MODE.PROOF || f.target === null) return 0;
  const target = bytesToHex(f.target);
  if (target !== C.SECP256K1_VERIFIER && target !== C.LEANSPHINCS_VERIFIER) return 0;
  const c = tryParseClaim(f.data);
  return 'error' in c ? 0 : c.proof.length;
}

export interface FrameGas {
  index: number;
  /** len(rlp(frame)): what the floor prices */
  encodedBytes: number;
  /** of those, the protocol-verifier proof bytes priced at the lower floor rate */
  floorProofBytes: number;
  /** frame_floor_gas */
  floorGas: bigint;
  dataTokens: bigint;
  dataCost: bigint;
  valueCost: bigint;
}

export interface GasBreakdown {
  frames: FrameGas[];
  intrinsicBase: bigint;
  perFrame: bigint;
  frameDataCost: bigint;
  valueTransferCost: bigint;
  /** frame_tx_intrinsic_gas */
  intrinsic: bigint;
  sumExecution: bigint;
  sumState: bigint;
  standardGasLimit: bigint;
  /** sum of len(rlp(frame)) */
  contentBytes: bigint;
  /** of contentBytes, the protocol-verifier proof bytes at PROOF_FLOOR_GAS_PER_BYTE */
  proofFloorBytes: bigint;
  calldataFloorGas: bigint;
  maxGas: bigint;
  floorBinds: boolean;
  /** max(intrinsic + sum execution, floor): what EIP-7825 caps */
  executionCapTerm: bigint;
  withinTxMaxGas: boolean;
  /** max_gas <= TX_MAX_TOTAL_GAS_LIMIT (EIP-8037) */
  withinTxMaxTotalGas: boolean;
  blobGas: bigint;
  /** block-level reservations, per dimension */
  executionReservation: bigint;
  stateReservation: bigint;
}

export function gasBreakdown(tx: FrameTx): GasBreakdown {
  const frames: FrameGas[] = tx.frames.map((f, index) => {
    const dataTokens = frameDataTokens(f);
    const encodedBytes = encodeFrame(f).length;
    const proofBytes = floorProofBytes(f);
    return {
      index,
      encodedBytes,
      floorProofBytes: proofBytes,
      floorGas: C.FLOOR_GAS_PER_BYTE * BigInt(encodedBytes - proofBytes) + C.PROOF_FLOOR_GAS_PER_BYTE * BigInt(proofBytes),
      dataTokens,
      dataCost: C.STANDARD_TOKEN_COST * dataTokens,
      valueCost: valueCost(tx, f),
    };
  });
  const sum = (xs: bigint[]): bigint => xs.reduce((a, b) => a + b, 0n);
  const intrinsicBase = C.FRAME_TX_INTRINSIC_COST;
  const perFrame = BigInt(tx.frames.length) * C.FRAME_TX_PER_FRAME_COST;
  const frameDataCost = sum(frames.map((f) => f.dataCost));
  const valueTransferCost = sum(frames.map((f) => f.valueCost));
  const intrinsic = intrinsicBase + perFrame + frameDataCost + valueTransferCost;
  const sumExecution = sum(tx.frames.map((f) => f.limits.execution));
  const sumState = sum(tx.frames.map((f) => f.limits.state));
  const standardGasLimit = intrinsic + sumExecution + sumState;
  const contentBytes = BigInt(frames.reduce((n, f) => n + f.encodedBytes, 0));
  const proofFloorBytes = BigInt(frames.reduce((n, f) => n + f.floorProofBytes, 0));
  const calldataFloorGas = C.FRAME_TX_INTRINSIC_COST + sum(frames.map((f) => f.floorGas));
  const floorSide = calldataFloorGas + sumState;
  const maxGas = standardGasLimit > floorSide ? standardGasLimit : floorSide;
  const execSide = intrinsic + sumExecution;
  const executionCapTerm = execSide > calldataFloorGas ? execSide : calldataFloorGas;
  return {
    frames,
    intrinsicBase,
    perFrame,
    frameDataCost,
    valueTransferCost,
    intrinsic,
    sumExecution,
    sumState,
    standardGasLimit,
    contentBytes,
    proofFloorBytes,
    calldataFloorGas,
    maxGas,
    floorBinds: floorSide > standardGasLimit,
    executionCapTerm,
    withinTxMaxGas: executionCapTerm <= C.TX_MAX_GAS_LIMIT,
    withinTxMaxTotalGas: maxGas <= C.TX_MAX_TOTAL_GAS_LIMIT,
    blobGas: BigInt(tx.blobVersionedHashes.length) * C.GAS_PER_BLOB,
    executionReservation: executionCapTerm,
    stateReservation: sumState,
  };
}

export interface FeeBudget {
  requiredMaxFee: bigint;
  /** tx.fees.max_fee >= required_max_fee */
  covered: boolean;
  /** total tip budget: min(tip_per_gas * max_gas, max_fee - required_max_fee) */
  maxPriorityFee: bigint;
  /** collected from the payer on approval */
  maxCost: bigint;
  /** what GASPRICE returns in every frame */
  gasPrice: bigint;
}

/** §Fee budget, at the including block's base fees. */
export function feeBudget(tx: FrameTx, g: GasBreakdown, baseFeePerGas: bigint, blobBaseFee: bigint): FeeBudget {
  const requiredMaxFee = g.maxGas * baseFeePerGas + g.blobGas * blobBaseFee;
  const covered = tx.maxFee >= requiredMaxFee;
  const tipCap = tx.maxPriorityFeePerGas * g.maxGas;
  const headroom = covered ? tx.maxFee - requiredMaxFee : 0n;
  const maxPriorityFee = tipCap < headroom ? tipCap : headroom;
  return {
    requiredMaxFee,
    covered,
    maxPriorityFee,
    maxCost: requiredMaxFee + maxPriorityFee,
    gasPrice: baseFeePerGas + (g.maxGas === 0n ? 0n : maxPriorityFee / g.maxGas),
  };
}
