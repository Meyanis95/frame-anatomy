/**
 * EIP-8141 frame transaction (type 0x06) codec, §Payload Encoding:
 *
 *   0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes])
 *   frames = [[mode, flags, target, limits, value, data], ...]
 *   limits = [execution, state]
 *   fees   = [max_fee, max_priority_fee_per_gas]
 *
 * The decoder is deliberately lenient about everything §Constraints checks
 * (sender length, mode value, reserved nonce_keys, ...) so that a malformed
 * transaction still opens in the inspector and shows up as a red rule, and
 * strict about everything that would make re-encoding ambiguous (arity,
 * canonical RLP, minimal integers). decode -> encode is always byte-identical.
 *
 * `target` is nullable: empty on the wire (0x80) means "resolves to tx.sender".
 */
import { bytesToBigint, bytesToHex, concatBytes } from './bytes';
import { decodeRlpExact, encodeBytes, encodeList, encodeUint, type RlpItem, type Span } from './rlp';
import { CONSTANTS as C, MODE, MODE_NAMES, SCOPE_NAMES, ATOMIC_BATCH_FLAG, ELIDED_FLAG } from './specs';

export interface FrameLimits {
  execution: bigint;
  state: bigint;
}

export interface Frame {
  mode: number;
  flags: number;
  /** null = empty on the wire = tx.sender */
  target: Uint8Array | null;
  limits: FrameLimits;
  value: bigint;
  data: Uint8Array;
}

export interface FrameTx {
  chainId: bigint;
  /** reserved; §Constraints requires it to be empty */
  nonceKeys: bigint[];
  nonce: bigint;
  sender: Uint8Array;
  frames: Frame[];
  maxFee: bigint;
  maxPriorityFeePerGas: bigint;
  blobVersionedHashes: Uint8Array[];
}

// ---------- claims (§Proof Frames) ----------

export interface Claim {
  k: number;
  m: number;
  key: Uint8Array;
  msg: Uint8Array;
  /** length of the claim, both length bytes included: 2 + k + m */
  length: number;
  proof: Uint8Array;
  /** msg is exactly 32 or 40 zero bytes: it stands for the signature hash of that length */
  msgIsSigHash: boolean;
}

export class ClaimError extends Error {}

/** `claim_length(data)`: throws ClaimError where the spec asserts. */
export function claimLength(data: Uint8Array): number {
  if (data.length < 2) throw new ClaimError(`data is ${data.length} byte(s); a claim needs at least the two length bytes`);
  const k = data[0]!;
  const m = data[1]!;
  if (k < 32 || k > 64) throw new ClaimError(`key length k = ${k}, must be 32..64`);
  if (m < 32 || m > 64) throw new ClaimError(`msg length m = ${m}, must be 32..64`);
  if (data.length < 2 + k + m) throw new ClaimError(`data is ${data.length} bytes, shorter than the claim it declares (${2 + k + m})`);
  if (data.subarray(2, 2 + k).every((b) => b === 0)) throw new ClaimError('key is all zero bytes');
  return 2 + k + m;
}

export function parseClaim(data: Uint8Array): Claim {
  const length = claimLength(data);
  const k = data[0]!;
  const m = data[1]!;
  const msg = data.slice(2 + k, length);
  return {
    k,
    m,
    key: data.slice(2, 2 + k),
    msg,
    length,
    proof: data.slice(length),
    msgIsSigHash: (m === 32 || m === 40) && msg.every((b) => b === 0),
  };
}

export function tryParseClaim(data: Uint8Array): Claim | { error: string } {
  try {
    return parseClaim(data);
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

/** `resolve_claim(data, sig_hash_40)`: the claim with a zero msg replaced by the signature hash of its length. */
export function resolveClaim(data: Uint8Array, sigHash40: Uint8Array): Uint8Array {
  const c = parseClaim(data);
  if (c.msgIsSigHash) return concatBytes(data.subarray(0, 2 + c.k), sigHash40.subarray(0, c.m));
  return data.slice(0, c.length);
}

// ---------- encode ----------

export function encodeFrame(f: Frame): Uint8Array {
  return encodeList([
    encodeUint(f.mode),
    encodeUint(f.flags),
    encodeBytes(f.target ?? new Uint8Array(0)),
    encodeList([encodeUint(f.limits.execution), encodeUint(f.limits.state)]),
    encodeUint(f.value),
    encodeBytes(f.data),
  ]);
}

/** The RLP payload, given each frame already encoded (lets the signature hash swap in elided frames). */
export function encodePayloadWithFrames(tx: FrameTx, encodedFrames: Uint8Array[]): Uint8Array {
  return encodeList([
    encodeUint(tx.chainId),
    encodeList(tx.nonceKeys.map((k) => encodeUint(k))),
    encodeUint(tx.nonce),
    encodeBytes(tx.sender),
    encodeList(encodedFrames),
    encodeList([encodeUint(tx.maxFee), encodeUint(tx.maxPriorityFeePerGas)]),
    encodeList(tx.blobVersionedHashes.map((h) => encodeBytes(h))),
  ]);
}

/** `0x06 || rlp(payload)`: the EIP-2718 typed transaction. */
export function rawFrameTx(tx: FrameTx): Uint8Array {
  return concatBytes(new Uint8Array([C.FRAME_TX_TYPE]), encodePayloadWithFrames(tx, tx.frames.map(encodeFrame)));
}

// ---------- decode ----------

export interface FieldNode {
  /** dotted path, e.g. `tx.frames[0].limits.execution` */
  path: string;
  label: string;
  /** absolute byte offsets into the raw transaction (type byte is offset 0) */
  span: Span;
  value?: string;
  note?: string;
  children?: FieldNode[];
}

export interface DecodedFrameTx {
  raw: Uint8Array;
  tx: FrameTx;
  tree: FieldNode;
}

export class FrameTxDecodeError extends Error {
  constructor(
    message: string,
    public readonly path: string,
  ) {
    super(`${path}: ${message}`);
    this.name = 'FrameTxDecodeError';
  }
}

function asList(item: RlpItem | undefined, path: string, arity?: number): RlpItem[] {
  if (!item || item.kind !== 'list') throw new FrameTxDecodeError('expected an RLP list', path);
  if (arity !== undefined && item.items.length !== arity)
    throw new FrameTxDecodeError(`expected a list of ${arity} items, got ${item.items.length}`, path);
  return item.items;
}

function asBytes(item: RlpItem | undefined, path: string): Uint8Array {
  if (!item || item.kind !== 'bytes') throw new FrameTxDecodeError('expected an RLP byte string, got a list', path);
  return item.bytes;
}

function asUint(item: RlpItem | undefined, path: string, maxBytes = 32): bigint {
  const b = asBytes(item, path);
  if (b.length > maxBytes) throw new FrameTxDecodeError(`integer is ${b.length} bytes, more than ${maxBytes}`, path);
  if (b.length > 0 && b[0] === 0) throw new FrameTxDecodeError('non-minimal integer (leading zero byte)', path);
  return bytesToBigint(b);
}

const fmt = (x: bigint): string => x.toLocaleString('en-US');
const hex = (b: Uint8Array): string => (b.length === 0 ? '(empty)' : bytesToHex(b));

function knownAddress(a: Uint8Array): string | undefined {
  const h = bytesToHex(a);
  if (h === C.SECP256K1_VERIFIER) return 'SECP256K1_VERIFIER';
  if (h === C.LEANSPHINCS_VERIFIER) return 'LEANSPHINCS_VERIFIER';
  if (h === C.EXPIRY_VERIFIER) return 'EXPIRY_VERIFIER';
  if (h === C.ENTRY_POINT) return 'ENTRY_POINT';
  if (h === C.DEFAULT_ACCOUNT) return 'DEFAULT_ACCOUNT';
  if (h === C.FACTORY_ADDRESS) return 'FACTORY_ADDRESS (EIP-7997)';
  return undefined;
}

export function describeFlags(mode: number, flags: number): string {
  if (flags === 0) return 'no approval scope';
  const parts: string[] = [];
  const scope = flags & 0x3;
  if (scope) parts.push(`may APPROVE ${SCOPE_NAMES[scope]}`);
  if (flags & ATOMIC_BATCH_FLAG) parts.push('ATOMIC_BATCH');
  if (flags & ELIDED_FLAG) parts.push('ELIDED_FLAG: exists only in the signature-hash preimage, invalid in a transaction');
  if (flags & ~(0x7 | ELIDED_FLAG)) parts.push('reserved bits set');
  if (mode === MODE.PROOF) parts.push('must be 0 in a proof frame');
  return parts.join(' + ');
}

function dataChildren(f: Frame, path: string, payloadStart: number): FieldNode[] | undefined {
  const at = (start: number, end: number): Span => ({ start: payloadStart + start, end: payloadStart + end });
  if (f.mode === MODE.PROOF) {
    const c = tryParseClaim(f.data);
    if ('error' in c) return undefined;
    const keyEnd = 2 + c.k;
    const nodes: FieldNode[] = [
      { path: `${path}.k`, label: 'k', span: at(0, 1), value: String(c.k), note: 'key length' },
      { path: `${path}.m`, label: 'm', span: at(1, 2), value: String(c.m), note: 'msg length' },
      { path: `${path}.key`, label: 'key', span: at(2, keyEnd), value: hex(c.key), note: 'who or what authorizes' },
      {
        path: `${path}.msg`,
        label: 'msg',
        span: at(keyEnd, c.length),
        value: hex(c.msg),
        note: c.msgIsSigHash ? `zero: stands for the ${c.m}-byte signature hash` : 'literal message',
      },
    ];
    if (c.proof.length > 0)
      nodes.push({
        path: `${path}.proof`,
        label: 'proof',
        span: at(c.length, f.data.length),
        value: `${c.proof.length} bytes`,
        note: 'elided from the signature hash and the transaction hash; only its length is signed',
      });
    return nodes;
  }
  return undefined;
}

function decodeFrame(item: RlpItem | undefined, path: string, index: number): { frame: Frame; node: FieldNode } {
  const items = asList(item, path, 6);
  const modeBig = asUint(items[0], `${path}.mode`, 1);
  const flagsBig = asUint(items[1], `${path}.flags`, 1);
  const targetBytes = asBytes(items[2], `${path}.target`);
  const limitItems = asList(items[3], `${path}.limits`, 2);
  const execution = asUint(limitItems[0], `${path}.limits.execution`);
  const state = asUint(limitItems[1], `${path}.limits.state`);
  const value = asUint(items[4], `${path}.value`);
  const data = asBytes(items[5], `${path}.data`);
  const frame: Frame = {
    mode: Number(modeBig),
    flags: Number(flagsBig),
    target: targetBytes.length === 0 ? null : targetBytes,
    limits: { execution, state },
    value,
    data,
  };
  const dataItem = items[5]!;
  const children: FieldNode[] = [
    { path: `${path}.mode`, label: 'mode', span: items[0]!.span, value: `${frame.mode} ${MODE_NAMES[frame.mode] ?? '(invalid)'}` },
    {
      path: `${path}.flags`,
      label: 'flags',
      span: items[1]!.span,
      value: `0x${frame.flags.toString(16)}`,
      note: describeFlags(frame.mode, frame.flags),
    },
    {
      path: `${path}.target`,
      label: 'target',
      span: items[2]!.span,
      value: frame.target ? hex(frame.target) : '(empty)',
      note: frame.target ? knownAddress(frame.target) : 'resolves to tx.sender',
    },
    {
      path: `${path}.limits`,
      label: 'limits',
      span: items[3]!.span,
      children: [
        { path: `${path}.limits.execution`, label: 'execution', span: limitItems[0]!.span, value: fmt(execution) },
        { path: `${path}.limits.state`, label: 'state', span: limitItems[1]!.span, value: fmt(state) },
      ],
    },
    { path: `${path}.value`, label: 'value', span: items[4]!.span, value: `${fmt(value)} wei` },
    {
      path: `${path}.data`,
      label: 'data',
      span: dataItem.span,
      value: data.length <= 40 ? hex(data) : `${data.length} bytes`,
      note: frame.mode === MODE.PROOF ? 'claim || proof' : undefined,
      children: dataChildren(frame, `${path}.data`, dataItem.payloadSpan.start),
    },
  ];
  return {
    frame,
    node: {
      path,
      label: `frame ${index}`,
      span: item!.span,
      value: MODE_NAMES[frame.mode] ?? `mode ${frame.mode}`,
      children,
    },
  };
}

export function decodeFrameTx(raw: Uint8Array): DecodedFrameTx {
  if (raw.length === 0) throw new FrameTxDecodeError('empty input', 'tx');
  if (raw[0] !== C.FRAME_TX_TYPE)
    throw new FrameTxDecodeError(`type byte is 0x${raw[0]!.toString(16).padStart(2, '0')}, a frame transaction starts with 0x06`, 'tx');
  const root = decodeRlpExact(raw, 1);
  const items = asList(root, 'tx', 7);

  const chainId = asUint(items[0], 'tx.chainId');
  const nonceKeyItems = asList(items[1], 'tx.nonceKeys');
  const nonceKeys = nonceKeyItems.map((it, i) => asUint(it, `tx.nonceKeys[${i}]`));
  const nonce = asUint(items[2], 'tx.nonce');
  const sender = asBytes(items[3], 'tx.sender');
  const frameItems = asList(items[4], 'tx.frames');
  const decodedFrames = frameItems.map((it, i) => decodeFrame(it, `tx.frames[${i}]`, i));
  const feeItems = asList(items[5], 'tx.fees', 2);
  const maxFee = asUint(feeItems[0], 'tx.fees.maxFee');
  const maxPriorityFeePerGas = asUint(feeItems[1], 'tx.fees.maxPriorityFeePerGas');
  const blobItems = asList(items[6], 'tx.blobVersionedHashes');
  const blobVersionedHashes = blobItems.map((it, i) => asBytes(it, `tx.blobVersionedHashes[${i}]`));

  const tx: FrameTx = {
    chainId,
    nonceKeys,
    nonce,
    sender,
    frames: decodedFrames.map((d) => d.frame),
    maxFee,
    maxPriorityFeePerGas,
    blobVersionedHashes,
  };

  const tree: FieldNode = {
    path: 'raw',
    label: 'frame transaction',
    span: { start: 0, end: raw.length },
    value: `${raw.length} bytes`,
    children: [
      { path: 'type', label: 'type', span: { start: 0, end: 1 }, value: '0x06', note: 'FRAME_TX_TYPE (EIP-2718)' },
      {
        path: 'tx',
        label: 'payload',
        span: root.span,
        note: 'rlp([chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes])',
        children: [
          { path: 'tx.chainId', label: 'chain_id', span: items[0]!.span, value: chainId.toString() },
          {
            path: 'tx.nonceKeys',
            label: 'nonce_keys',
            span: items[1]!.span,
            value: nonceKeys.length === 0 ? '[]' : `[${nonceKeys.join(', ')}]`,
            note: 'reserved, must be empty',
          },
          { path: 'tx.nonce', label: 'nonce', span: items[2]!.span, value: nonce.toString() },
          { path: 'tx.sender', label: 'sender', span: items[3]!.span, value: hex(sender) },
          {
            path: 'tx.frames',
            label: 'frames',
            span: items[4]!.span,
            value: `${tx.frames.length} frame(s)`,
            children: decodedFrames.map((d) => d.node),
          },
          {
            path: 'tx.fees',
            label: 'fees',
            span: items[5]!.span,
            children: [
              { path: 'tx.fees.maxFee', label: 'max_fee', span: feeItems[0]!.span, value: `${fmt(maxFee)} wei`, note: 'total budget, not a per-gas price' },
              {
                path: 'tx.fees.maxPriorityFeePerGas',
                label: 'max_priority_fee_per_gas',
                span: feeItems[1]!.span,
                value: `${fmt(maxPriorityFeePerGas)} wei`,
              },
            ],
          },
          {
            path: 'tx.blobVersionedHashes',
            label: 'blob_versioned_hashes',
            span: items[6]!.span,
            value: `${blobVersionedHashes.length} blob(s)`,
            children: blobItems.map((it, i) => ({
              path: `tx.blobVersionedHashes[${i}]`,
              label: `[${i}]`,
              span: it.span,
              value: hex(blobVersionedHashes[i]!),
            })),
          },
        ],
      },
    ],
  };
  return { raw, tx, tree };
}

export function findNode(tree: FieldNode, path: string): FieldNode | null {
  if (tree.path === path) return tree;
  for (const c of tree.children ?? []) {
    const hit = findNode(c, path);
    if (hit) return hit;
  }
  return null;
}

/** `frame.target if frame.target is not None else tx.sender` */
export function resolvedTarget(tx: FrameTx, f: Frame): Uint8Array {
  return f.target ?? tx.sender;
}
