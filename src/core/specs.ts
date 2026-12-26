/**
 * The one spec this tool implements, pinned to a commit. EIP-8141 is a moving
 * draft: every rule, constant and hash here is a reading of the text at this
 * commit and nothing else.
 */

export const SPEC_PIN = {
  eip: 'EIP-8141',
  title: 'Frame Transaction (type 0x06)',
  commit: 'ab15ef231550cb202792fa99e16e821ba10fbc7b',
  short: 'ab15ef2',
  date: '2026-12-24',
  status: 'Draft',
  url: 'https://github.com/ethereum/EIPs/blob/ab15ef231550cb202792fa99e16e821ba10fbc7b/EIPS/eip-8141.md',
} as const;

/** Link to a section of the pinned text (GitHub heading anchors). */
export function specUrl(anchor: string): string {
  return `${SPEC_PIN.url}#${anchor}`;
}

/** §Constants, plus the parameters the EIP imports from other EIPs. */
export const CONSTANTS = {
  FRAME_TX_TYPE: 0x06,
  FRAME_TX_INTRINSIC_COST: 9_000n,
  FRAME_TX_PER_FRAME_COST: 475n,
  /** floor rate for the proof of a protocol verifier this EIP defines */
  PROOF_FLOOR_GAS_PER_BYTE: 48n,
  ENTRY_POINT: '0x00000000000000000000000000000000000000aa',
  EXPIRY_VERIFIER: '0x81413f0cf12e9b6a49b1d0439e081c577d57ffff',
  EXPIRY_DATA_LENGTH: 8,
  MAX_FRAMES: 64,
  SECP256K1N: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  /** provisional devnet assignment */
  SECP256K1_VERIFIER: '0x00000000000000000000000000000000000081a1',
  /** provisional devnet assignment */
  LEANSPHINCS_VERIFIER: '0x00000000000000000000000000000000000081a3',
  /** default-code operations use 1-byte selectors */
  SET_DELEGATE_SELECTOR: 0x00,
  SET_DELEGATE_DATA_LENGTH: 21,
  /** provisional devnet assignment; stands for the default code, holds no code */
  DEFAULT_ACCOUNT: '0x0000000000000000000000000000000000008141',
  /** EIP-7997 deterministic CREATE2 factory: the target of a deploy frame */
  FACTORY_ADDRESS: '0x4e59b44847b379578588920ca78fbf26c0b4956c',
  SET_KEY_SELECTOR: 0x01,
  /** SET_KEY_SELECTOR || verifier (20) || key (32..64) */
  SET_KEY_DATA_MIN_LENGTH: 53,
  SET_KEY_DATA_MAX_LENGTH: 85,
  KEY_SLOT: '0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500',
  VOUCH_SELECTOR: 0x02,
  VOUCH_DATA_LENGTH: 65,

  // ---- imported ----
  TX_MAX_GAS_LIMIT: 16_777_216n, // EIP-7825
  TX_MAX_TOTAL_GAS_LIMIT: 4_294_967_295n, // EIP-8037
  TX_VALUE_COST: 6_000n, // EIP-2780
  CPSB: 1_530n, // EIP-8037
  STATE_BYTES_PER_NEW_ACCOUNT: 120n, // EIP-8037
  STATE_BYTES_PER_AUTH_BASE: 23n, // EIP-8037
  SETSELFDELEGATE_WRITE_GAS: 9_000n, // EIP-7851
  VOUCH_GAS: 100n, // EIP-8565
  STANDARD_TOKEN_COST: 4n, // EIP-7976
  TOTAL_COST_FLOOR_PER_TOKEN: 16n, // EIP-7976
  FLOOR_GAS_PER_BYTE: 64n, // TOTAL_COST_FLOOR_PER_TOKEN * 4
  GAS_PER_BLOB: 131_072n, // EIP-4844
  VERSIONED_HASH_VERSION_KZG: 0x01, // EIP-4844
  MAX_BLOBS_PER_TX: 6, // EIP-7594

  // ---- protocol verifiers (§Protocol Verifiers) ----
  SECP256K1_VERIFY_GAS: 3_000n,
  LEANSPHINCS_VERIFY_GAS: 23_500n,
  SECP256K1_PROOF_LENGTH: 65,
  LEANSPHINCS_KEY_LENGTH: 40,
  /** the verifier accepts only 40-byte messages, passed unchanged */
  LEANSPHINCS_MSG_LENGTH: 40,
  LEANSPHINCS_PROOF_LENGTH: 6_772,
  /** EIP-2929 warm access: a protocol verifier is pre-warmed in a proof frame's own access sets. */
  WARM_ACCESS_COST: 100n,

  // ---- §Mempool: policy, not consensus ----
  MAX_VERIFY_GAS: 100_000n,
  MAX_VERIFY_STATE_GAS: 500_000n,
} as const;

export const MODE = { DEFAULT: 0, VERIFY: 1, SENDER: 2, PROOF: 3 } as const;
export const MODE_NAMES: Record<number, string> = { 0: 'DEFAULT', 1: 'VERIFY', 2: 'SENDER', 3: 'PROOF' };

export const APPROVE_PAYMENT = 0x1;
export const APPROVE_EXECUTION = 0x2;
export const APPROVE_SCOPE_MASK = 0x3;
export const ATOMIC_BATCH_FLAG = 0x4;
/** Marks a proof frame whose proof is elided, in the signature-hash preimage only: valid with no mode. */
export const ELIDED_FLAG = 0x40;
export const SCOPE_NAMES = ['none', 'PAYMENT', 'EXECUTION', 'EXECUTION_AND_PAYMENT'] as const;
