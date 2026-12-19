/**
 * Static opcode scan of pasted runtime bytecode, in two contexts:
 *
 *  - 'validation': code reached by the validation prefix of a public-mempool
 *    transaction (§Banned Opcodes, §Validation Trace Rules).
 *  - 'pure': a contract verifier called by a PROOF frame (§Pure Context).
 *    This one is consensus, not policy: a hit that executes is an exceptional
 *    halt, the claim does not hold, and the transaction is invalid.
 *
 * The disassembly skips PUSH operands, but it is still static: a hit may sit
 * in dead code, and 'conditional' findings depend on the trace. A clean scan
 * is a good sign, never a proof; simulation on a node has the final word.
 *
 * Not scanned: SETSELFDELEGATE (EIP-7851) is banned in validation, but
 * EIP-8141 does not give its opcode byte.
 */

export type ScanContext = 'validation' | 'pure';
export type Severity = 'banned' | 'conditional';

export interface OpcodeFinding {
  offset: number;
  opcode: number;
  name: string;
  severity: Severity;
  note: string;
}

type Table = Record<number, { name: string; severity: Severity; note: string }>;

const ban = (name: string, note: string): Table[number] => ({ name, severity: 'banned', note });
const cond = (name: string, note: string): Table[number] => ({ name, severity: 'conditional', note });

const ENV = 'reads the block or the fee market: validity would change without any transaction touching the sender';
const VALIDATION: Table = {
  0x31: ban('BALANCE', 'balances are third-party mutable state'),
  0x3a: ban('GASPRICE', ENV),
  0x40: ban('BLOCKHASH', ENV),
  0x41: ban('COINBASE', ENV),
  0x42: cond('TIMESTAMP', 'allowed only in the canonical expiry verifier code at EXPIRY_VERIFIER'),
  0x43: ban('NUMBER', ENV),
  0x44: ban('PREVRANDAO', ENV),
  0x45: ban('GASLIMIT', ENV),
  0x47: ban('SELFBALANCE', 'balances are mutable state'),
  0x48: ban('BASEFEE', ENV),
  0x4a: ban('BLOBBASEFEE', ENV),
  0x4b: ban('SLOTNUM', ENV),
  0x54: cond('SLOAD', "only tx.sender's storage may be read, including through CALL* and DELEGATECALL"),
  0x55: cond('SSTORE', "only to tx.sender's storage, inside the first deploy frame"),
  0x5a: cond('GAS', 'allowed only when immediately followed by a *CALL instruction'),
  0xf0: cond('CREATE', 'only inside the first deploy frame'),
  0xf5: cond('CREATE2', 'only inside the first deploy frame'),
  0xf6: cond('SETDELEGATE', 'EIP-7819; only inside the first deploy frame'),
  0xfe: ban('INVALID', 'banned during the validation prefix'),
  0xff: ban('SELFDESTRUCT', 'banned in validation; in any frame transaction it reverts the call frame'),
};

const CTX = 'reads the call context, another account, the chain, the block or the transaction: exceptional halt in the pure context';
const WRITE = 'a state change; the pure context keeps the STATICCALL restrictions';
const PURE: Table = {
  0x30: ban('ADDRESS', CTX),
  0x31: ban('BALANCE', CTX),
  0x32: ban('ORIGIN', CTX),
  0x33: ban('CALLER', CTX),
  0x3a: ban('GASPRICE', CTX),
  0x3b: ban('EXTCODESIZE', CTX),
  0x3c: ban('EXTCODECOPY', CTX),
  0x3f: ban('EXTCODEHASH', CTX),
  0x40: ban('BLOCKHASH', CTX),
  0x41: ban('COINBASE', CTX),
  0x42: ban('TIMESTAMP', CTX),
  0x43: ban('NUMBER', CTX),
  0x44: ban('PREVRANDAO', CTX),
  0x45: ban('GASLIMIT', CTX),
  0x46: ban('CHAINID', CTX),
  0x47: ban('SELFBALANCE', CTX),
  0x48: ban('BASEFEE', CTX),
  0x49: ban('BLOBHASH', CTX),
  0x4a: ban('BLOBBASEFEE', CTX),
  0x4b: ban('SLOTNUM', CTX),
  0x54: ban('SLOAD', CTX),
  0x55: ban('SSTORE', WRITE),
  0x5c: ban('TLOAD', CTX),
  0x5d: ban('TSTORE', WRITE),
  0xa0: ban('LOG0', WRITE),
  0xa1: ban('LOG1', WRITE),
  0xa2: ban('LOG2', WRITE),
  0xa3: ban('LOG3', WRITE),
  0xa4: ban('LOG4', WRITE),
  0xaa: ban('APPROVE', CTX),
  0xb0: ban('TXPARAM', CTX),
  0xb1: ban('FRAMEDATALOAD', CTX),
  0xb2: ban('FRAMEDATACOPY', CTX),
  0xb3: ban('FRAMEPARAM', CTX),
  0xb4: ban('HASCLAIM', CTX),
  0xf0: ban('CREATE', WRITE),
  0xf1: ban('CALL', 'exceptional halt in the pure context'),
  0xf2: ban('CALLCODE', 'exceptional halt in the pure context'),
  0xf4: ban('DELEGATECALL', 'exceptional halt in the pure context'),
  0xf5: ban('CREATE2', WRITE),
  0xfa: cond('STATICCALL', 'allowed only to an active precompile that reads no state'),
  0xff: ban('SELFDESTRUCT', 'reverts the call frame in any frame transaction'),
};

export interface ScanResult {
  findings: OpcodeFinding[];
  /** code-level problems that are not about a single opcode */
  notes: string[];
}

export function scanBytecode(code: Uint8Array, context: ScanContext): ScanResult {
  const table = context === 'pure' ? PURE : VALIDATION;
  const findings: OpcodeFinding[] = [];
  const notes: string[] = [];
  if (code.length >= 3 && code[0] === 0xef && code[1] === 0x01 && (code[2] === 0x00 || code[2] === 0x01))
    notes.push(
      context === 'pure'
        ? 'this is a delegation indicator (0xef01..): a delegated account cannot be a verifier, because its code can change.'
        : 'this is a delegation indicator (0xef01..): validation may not call or inspect an account that uses a delegation, except tx.sender itself.',
    );
  else if (context === 'pure' && code[0] === 0xef) notes.push('code beginning with 0xEF cannot succeed as a verifier under this EIP.');

  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc]!;
    const hit = table[op];
    if (hit) {
      // GAS immediately followed by a *CALL is the ordinary way to forward gas.
      const next = code[pc + 1];
      const gasBeforeCall = context === 'validation' && op === 0x5a && next !== undefined && [0xf1, 0xf2, 0xf4, 0xfa].includes(next);
      if (!gasBeforeCall) findings.push({ offset: pc, opcode: op, ...hit });
    }
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f; // PUSH1..PUSH32 operand
  }
  return { findings, notes };
}
