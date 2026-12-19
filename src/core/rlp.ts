/**
 * Minimal RLP with byte-span tracking.
 *
 * Hand-rolled (rather than a library) because the visualizer needs every decoded
 * node to remember exactly which bytes it came from: `span` covers the whole
 * RLP item (header + payload), `payloadSpan` just the payload. Offsets are
 * absolute into the buffer passed to `decodeRlp`, so decoding a raw
 * `0x06 || rlp(...)` transaction at offset 1 yields spans that index the raw bytes.
 *
 * Decoding is canonical-only: non-minimal length
 * forms and single bytes < 0x80 wrapped in a 0x81 header are rejected, so
 * re-encoding a decoded tree is always byte-identical to the input.
 */
import { bigintToMinimalBytes, concatBytes } from './bytes';

export interface Span {
  start: number;
  end: number; // exclusive
}

export type RlpItem =
  | { kind: 'bytes'; bytes: Uint8Array; span: Span; payloadSpan: Span }
  | { kind: 'list'; items: RlpItem[]; span: Span; payloadSpan: Span };

export class RlpError extends Error {
  constructor(
    message: string,
    public readonly offset: number,
  ) {
    super(`${message} (at byte offset ${offset})`);
    this.name = 'RlpError';
  }
}

export function decodeRlp(buf: Uint8Array, offset = 0): { item: RlpItem; end: number } {
  if (offset >= buf.length) throw new RlpError('unexpected end of input', offset);
  const first = buf[offset]!;

  // Single byte, value < 0x80: the byte is its own encoding.
  if (first < 0x80) {
    const span = { start: offset, end: offset + 1 };
    return { item: { kind: 'bytes', bytes: buf.slice(offset, offset + 1), span, payloadSpan: span }, end: offset + 1 };
  }

  // Byte string.
  if (first <= 0xbf) {
    let payloadStart: number;
    let payloadLen: number;
    if (first <= 0xb7) {
      payloadLen = first - 0x80;
      payloadStart = offset + 1;
      if (payloadLen === 1) {
        if (payloadStart >= buf.length) throw new RlpError('unexpected end of input in string payload', payloadStart);
        if (buf[payloadStart]! < 0x80)
          throw new RlpError('non-canonical: single byte < 0x80 must encode as itself', offset);
      }
    } else {
      const lenOfLen = first - 0xb7;
      payloadStart = offset + 1 + lenOfLen;
      payloadLen = readLength(buf, offset + 1, lenOfLen);
      if (payloadLen < 56) throw new RlpError('non-canonical: long-form length < 56', offset);
    }
    const end = payloadStart + payloadLen;
    if (end > buf.length) throw new RlpError('string payload extends past end of input', offset);
    return {
      item: {
        kind: 'bytes',
        bytes: buf.slice(payloadStart, end),
        span: { start: offset, end },
        payloadSpan: { start: payloadStart, end },
      },
      end,
    };
  }

  // List.
  let payloadStart: number;
  let payloadLen: number;
  if (first <= 0xf7) {
    payloadLen = first - 0xc0;
    payloadStart = offset + 1;
  } else {
    const lenOfLen = first - 0xf7;
    payloadStart = offset + 1 + lenOfLen;
    payloadLen = readLength(buf, offset + 1, lenOfLen);
    if (payloadLen < 56) throw new RlpError('non-canonical: long-form length < 56', offset);
  }
  const payloadEnd = payloadStart + payloadLen;
  if (payloadEnd > buf.length) throw new RlpError('list payload extends past end of input', offset);

  const items: RlpItem[] = [];
  let cursor = payloadStart;
  while (cursor < payloadEnd) {
    const child = decodeRlp(buf, cursor);
    if (child.end > payloadEnd) throw new RlpError('list item extends past list payload', cursor);
    items.push(child.item);
    cursor = child.end;
  }
  return {
    item: {
      kind: 'list',
      items,
      span: { start: offset, end: payloadEnd },
      payloadSpan: { start: payloadStart, end: payloadEnd },
    },
    end: payloadEnd,
  };
}

/** Decode a single item that must consume the buffer exactly from `offset` to the end. */
export function decodeRlpExact(buf: Uint8Array, offset = 0): RlpItem {
  const { item, end } = decodeRlp(buf, offset);
  if (end !== buf.length) throw new RlpError(`trailing bytes after RLP item (${buf.length - end} extra)`, end);
  return item;
}

function readLength(buf: Uint8Array, start: number, lenOfLen: number): number {
  if (start + lenOfLen > buf.length) throw new RlpError('unexpected end of input in length field', start);
  if (lenOfLen > 4) throw new RlpError('length field too large', start);
  if (buf[start] === 0) throw new RlpError('non-canonical: leading zero in length field', start);
  let len = 0;
  for (let i = 0; i < lenOfLen; i++) len = len * 256 + buf[start + i]!;
  return len;
}

// ---------- encoding ----------

export function encodeBytes(b: Uint8Array): Uint8Array {
  if (b.length === 1 && b[0]! < 0x80) return b;
  if (b.length < 56) return concatBytes(new Uint8Array([0x80 + b.length]), b);
  const lb = lengthBytes(b.length);
  return concatBytes(new Uint8Array([0xb7 + lb.length]), lb, b);
}

/** `children` are already-encoded RLP items. */
export function encodeList(children: Uint8Array[]): Uint8Array {
  const body = concatBytes(...children);
  if (body.length < 56) return concatBytes(new Uint8Array([0xc0 + body.length]), body);
  const lb = lengthBytes(body.length);
  return concatBytes(new Uint8Array([0xf7 + lb.length]), lb, body);
}

/** Non-negative integer as minimal big-endian bytes (0 encodes as empty string, 0x80). */
export function encodeUint(x: bigint | number): Uint8Array {
  return encodeBytes(bigintToMinimalBytes(typeof x === 'number' ? BigInt(x) : x));
}

function lengthBytes(n: number): Uint8Array {
  const out: number[] = [];
  while (n > 0) {
    out.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return new Uint8Array(out);
}
