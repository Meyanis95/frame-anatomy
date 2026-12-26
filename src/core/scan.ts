/**
 * Static opcode scan of pasted runtime bytecode, in two contexts:
 *
 *  - 'validation': code the sender's VERIFY frame runs in a public-mempool
 *    transaction (§Mempool, Validation Prefix). Policy, not consensus, except
 *    for state changes, which the STATICCALL of any VERIFY frame forbids.
 *  - 'deploy': the initcode of a deploy frame in a public-mempool
 *    transaction. The same policy, except that it is not static.
 *  - 'pure': a contract verifier called by a PROOF frame (§Pure Context).
 *    This one is consensus: a hit that executes is an exceptional halt, the
 *    claim does not hold, and the transaction is invalid.
 *
 * The disassembly skips PUSH operands, but it is still static: a hit may sit
 * in dead code, and 'conditional' findings depend on the trace. A clean scan
 * is a good sign, never a proof; simulation on a node has the final word.
 */

export type ScanContext = 'validation' | 'deploy' | 'pure';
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
const OTHER = "reads another account's state: only tx.sender's own storage may be read";
const STATIC = 'a state change: a VERIFY frame runs as a STATICCALL, so this halts and the transaction is invalid';
const NO_CALL = 'the only call allowed is a STATICCALL to a precompile permitted in the pure context';
const VALIDATION: Table = {
  0x31: ban('BALANCE', 'balances change without the sender acting'),
  0x3a: ban('GASPRICE', ENV),
  0x3b: ban('EXTCODESIZE', OTHER),
  0x3c: ban('EXTCODECOPY', OTHER),
  0x3f: ban('EXTCODEHASH', OTHER),
  0x40: ban('BLOCKHASH', ENV),
  0x41: ban('COINBASE', ENV),
  0x42: ban('TIMESTAMP', `${ENV}; a deadline goes in an expiry verifier frame instead`),
  0x43: ban('NUMBER', ENV),
  0x44: ban('PREVRANDAO', ENV),
  0x45: ban('GASLIMIT', ENV),
  0x47: ban('SELFBALANCE', 'balances change without the sender acting'),
  0x48: ban('BASEFEE', ENV),
  0x4a: ban('BLOBBASEFEE', ENV),
  0x4b: ban('SLOTNUM', ENV),
  0x54: cond('SLOAD', "only tx.sender's own storage may be read"),
  0x55: ban('SSTORE', STATIC),
  0x5a: cond('GAS', 'allowed only immediately before a STATICCALL to a pure-context precompile'),
  0x5d: ban('TSTORE', STATIC),
  0xa0: ban('LOG0', STATIC),
  0xa1: ban('LOG1', STATIC),
  0xa2: ban('LOG2', STATIC),
  0xa3: ban('LOG3', STATIC),
  0xa4: ban('LOG4', STATIC),
  0xb3: cond('FRAMEPARAM', 'allowed, except reading FRAMEPARAM_EXECUTION_GAS_USED (param 0x0A)'),
  0xf0: ban('CREATE', STATIC),
  0xf1: ban('CALL', NO_CALL),
  0xf2: ban('CALLCODE', NO_CALL),
  0xf4: ban('DELEGATECALL', `${NO_CALL}; this excludes proxies and library calls`),
  0xf5: ban('CREATE2', STATIC),
  0xfa: cond('STATICCALL', 'allowed only to a precompile permitted in the pure context'),
  0xff: ban('SELFDESTRUCT', STATIC),
};

/** Initcode of a deploy frame: the VERIFY frame rules, but not static, and no CREATE, CREATE2 or SELFDESTRUCT. */
const NOT_IN_INITCODE = 'the initcode of a deploy frame must not execute this';
const NOT_STATIC = [0x55, 0x5d, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4];
const DEPLOY: Table = {
  ...Object.fromEntries(Object.entries(VALIDATION).filter(([op]) => !NOT_STATIC.includes(Number(op)))),
  0xf0: ban('CREATE', NOT_IN_INITCODE),
  0xf5: ban('CREATE2', NOT_IN_INITCODE),
  0xff: ban('SELFDESTRUCT', NOT_IN_INITCODE),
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
  0xff: ban('SELFDESTRUCT', WRITE),
};

export interface ScanResult {
  findings: OpcodeFinding[];
  /** code-level problems that are not about a single opcode */
  notes: string[];
}

export function scanBytecode(code: Uint8Array, context: ScanContext): ScanResult {
  const table = context === 'pure' ? PURE : context === 'deploy' ? DEPLOY : VALIDATION;
  const findings: OpcodeFinding[] = [];
  const notes: string[] = [];
  if (code.length >= 3 && code[0] === 0xef && code[1] === 0x01 && (code[2] === 0x00 || code[2] === 0x01))
    notes.push(
      context === 'pure'
        ? 'this is a delegation indicator (0xef01..): a delegated account cannot be a verifier, because its code can change.'
        : 'this is a delegation indicator (0xef01..): the sender may be delegated, but only to an existing, non-delegated contract. Paste the code of the delegate instead.',
    );
  else if (context === 'pure' && code[0] === 0xef) notes.push('code beginning with 0xEF cannot succeed as a verifier under this EIP.');

  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc]!;
    const hit = table[op];
    if (hit) {
      // GAS immediately followed by STATICCALL is the ordinary way to forward gas to a precompile.
      const next = code[pc + 1];
      const gasBeforeCall = context !== 'pure' && op === 0x5a && next === 0xfa;
      if (!gasBeforeCall) findings.push({ offset: pc, opcode: op, ...hit });
    }
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f; // PUSH1..PUSH32 operand
  }
  return { findings, notes };
}
