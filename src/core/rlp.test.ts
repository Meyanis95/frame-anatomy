import { describe, expect, it } from 'vitest';
import { bytesToHex, hexToBytes } from './bytes';
import { decodeRlp, decodeRlpExact, encodeBytes, encodeList, encodeUint, RlpError } from './rlp';

describe('RLP encoding pitfalls (the classic byte-exactness failures)', () => {
  it('0 encodes as 0x80 (empty string), not 0x00', () => {
    expect(bytesToHex(encodeUint(0))).toBe('0x80');
  });
  it('single bytes < 0x80 encode as themselves', () => {
    expect(bytesToHex(encodeUint(0x7f))).toBe('0x7f');
    expect(bytesToHex(encodeBytes(new Uint8Array([0x01])))).toBe('0x01');
  });
  it('0x80 needs a length prefix', () => {
    expect(bytesToHex(encodeUint(0x80))).toBe('0x8180');
  });
  it('integers are minimal big-endian', () => {
    expect(bytesToHex(encodeUint(0x5208n))).toBe('0x825208');
    expect(bytesToHex(encodeUint(0x6fc23ac00n))).toBe('0x8506fc23ac00');
  });
  it('empty list is 0xc0', () => {
    expect(bytesToHex(encodeList([]))).toBe('0xc0');
  });
  it('long strings (≥56 bytes) use long form', () => {
    const b = new Uint8Array(65).fill(1);
    expect(bytesToHex(encodeBytes(b), false).slice(0, 4)).toBe('b841');
  });
});

describe('canonical-only decoding', () => {
  it('rejects 0x81-wrapped single bytes < 0x80', () => {
    expect(() => decodeRlpExact(hexToBytes('8105'))).toThrow(RlpError);
  });
  it('rejects long-form lengths < 56', () => {
    expect(() => decodeRlpExact(hexToBytes('b801ff'))).toThrow(/long-form/);
  });
  it('rejects leading zeros in length fields', () => {
    const payload = 'aa'.repeat(56);
    expect(() => decodeRlpExact(hexToBytes('b90038' + payload))).toThrow(/leading zero/);
  });
  it('rejects trailing bytes in exact mode', () => {
    expect(() => decodeRlpExact(hexToBytes('c0c0'))).toThrow(/trailing/);
  });
  it('rejects truncated input', () => {
    expect(() => decodeRlpExact(hexToBytes('b841'))).toThrow(RlpError);
    expect(() => decodeRlpExact(hexToBytes('c5'))).toThrow(RlpError);
  });
});

describe('span tracking', () => {
  it('spans are absolute when decoding at a non-zero offset', () => {
    // 0x06 prefix + list [0x42, "abcd"]
    const buf = hexToBytes('06c44282abcd');
    const { item } = decodeRlp(buf, 1);
    expect(item.span).toEqual({ start: 1, end: 6 });
    if (item.kind !== 'list') throw new Error('expected list');
    expect(item.items[0]!.span).toEqual({ start: 2, end: 3 });
    expect(item.items[1]!.span).toEqual({ start: 3, end: 6 });
    expect(item.items[1]!.payloadSpan).toEqual({ start: 4, end: 6 });
  });
});
