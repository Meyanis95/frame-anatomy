/** Byte-array helpers. All core code works on Uint8Array; hex only at the edges. */

export function hexToBytes(hex: string): Uint8Array {
  let h = hex.trim();
  if (h.startsWith('0x') || h.startsWith('0X')) h = h.slice(2);
  h = h.replace(/\s+/g, '');
  if (h.length % 2 !== 0) throw new Error(`odd-length hex string (${h.length} nibbles)`);
  if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error('non-hex character in input');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array, prefix = true): string {
  let s = prefix ? '0x' : '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Minimal big-endian bytes of a non-negative bigint (empty for 0). */
export function bigintToMinimalBytes(x: bigint): Uint8Array {
  if (x < 0n) throw new Error('negative integer');
  if (x === 0n) return new Uint8Array(0);
  let h = x.toString(16);
  if (h.length % 2 !== 0) h = '0' + h;
  return hexToBytes(h);
}

/** Interpret bytes as a big-endian unsigned integer (empty = 0). */
export function bytesToBigint(b: Uint8Array): bigint {
  let x = 0n;
  for (const byte of b) x = (x << 8n) | BigInt(byte);
  return x;
}

export function bigintToFixedBytes(x: bigint, length: number): Uint8Array {
  const min = bigintToMinimalBytes(x);
  if (min.length > length) throw new Error(`integer does not fit in ${length} bytes`);
  const out = new Uint8Array(length);
  out.set(min, length - min.length);
  return out;
}

export const U64_MAX = (1n << 64n) - 1n;
export const U256_MAX = (1n << 256n) - 1n;
