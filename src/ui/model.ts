/** UI view-model: parse input, span lookups for the bidirectional hover. */
import { hexToBytes } from '../core/bytes';
import { decodeFrameTx, type DecodedFrameTx, type FieldNode } from '../core/frametx';
import { decodeRlpExact } from '../core/rlp';
import { evaluate, type EvalParams, type Evaluation } from '../core/rules';

export interface Parsed {
  decoded: DecodedFrameTx;
  evaluation: Evaluation;
}

export interface ParseFailure {
  message: string;
  /** the payload after 0x06 is valid RLP, so the failure is interpretation, not framing */
  rlpOk: boolean;
}

export function parseInput(hex: string, params: EvalParams): Parsed | ParseFailure {
  let raw: Uint8Array;
  try {
    raw = hexToBytes(hex);
  } catch (e) {
    return { message: e instanceof Error ? e.message : String(e), rlpOk: false };
  }
  try {
    const decoded = decodeFrameTx(raw);
    return { decoded, evaluation: evaluate(decoded.tx, params) };
  } catch (e) {
    let rlpOk = false;
    if (raw.length > 1 && raw[0] === 0x06) {
      try {
        decodeRlpExact(raw, 1);
        rlpOk = true;
      } catch {
        rlpOk = false;
      }
    }
    return { message: e instanceof Error ? e.message : String(e), rlpOk };
  }
}

export function isParsed(p: Parsed | ParseFailure): p is Parsed {
  return 'decoded' in p;
}

/** The chain of nodes from the root down to the deepest one containing `offset`. */
export function pathAtOffset(tree: FieldNode, offset: number): FieldNode[] {
  const chain: FieldNode[] = [];
  let node: FieldNode | null = tree;
  while (node) {
    if (offset < node.span.start || offset >= node.span.end) break;
    chain.push(node);
    node = node.children?.find((c) => offset >= c.span.start && offset < c.span.end) ?? null;
  }
  return chain;
}

export function nodeAtOffset(tree: FieldNode, offset: number): FieldNode | null {
  return pathAtOffset(tree, offset).at(-1) ?? null;
}

export const fmt = (x: bigint): string => x.toLocaleString('en-US');

/** Parse a user-typed non-negative integer ("1_000", "1,000", "30 gwei" is not supported). */
export function parseAmount(s: string): bigint | null {
  const t = s.replaceAll('_', '').replaceAll(',', '').trim();
  if (!/^\d+$/.test(t)) return null;
  return BigInt(t);
}
