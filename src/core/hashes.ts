/**
 * The hashes of a frame transaction.
 *
 * §Signature Hash — what signers sign:
 *   sig_hash_40 = shake256(0x06 || rlp(elided), 40),  sig_hash = sig_hash_40[:32]
 *   where every PROOF frame is replaced by its elided form: `flags` gains
 *   ELIDED_FLAG (0x40) and `data` becomes claim || uint32be(len(proof)).
 *   The claim is committed, the proof only by its length. A frame that already
 *   carries ELIDED_FLAG is hashed unchanged. The first 32 bytes are NOT
 *   keccak(preimage).
 *
 * §Transaction Hash — what identifies the transaction:
 *   tx_hash = sig_hash. Variants that differ only in same-length proofs share it.
 *
 * §Networking — what identifies the exact bytes between peers:
 *   payload_hash = keccak256(0x06 || payload), proofs included.
 *
 * The signature hash throws ClaimError when a proof frame's claim is malformed,
 * exactly where the spec's `claim_length` asserts: such a transaction has none.
 */
import { keccak_256, shake256 as nobleShake256 } from '@noble/hashes/sha3.js';
import { concatBytes } from './bytes';
import { claimLength, encodeFrame, encodePayloadWithFrames, rawFrameTx, type Frame, type FrameTx } from './frametx';
import { CONSTANTS as C, ELIDED_FLAG, MODE } from './specs';

export function keccak256(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function shake256(data: Uint8Array, n: number): Uint8Array {
  return nobleShake256(data, { dkLen: n });
}

/** `elide(frame)`: the form of a frame that the signature hash covers. */
export function elide(f: Frame): Frame {
  if (f.mode !== MODE.PROOF || (f.flags & ELIDED_FLAG) !== 0) return f;
  const end = claimLength(f.data);
  const n = f.data.length - end;
  if (n >= 2 ** 32) throw new Error('proof is 2^32 bytes or longer');
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, n);
  return { ...f, flags: f.flags | ELIDED_FLAG, data: concatBytes(f.data.subarray(0, end), length) };
}

/** `0x06 || rlp(elided)`: the bytes that get hashed. */
export function sigHashPreimage(tx: FrameTx): Uint8Array {
  return concatBytes(new Uint8Array([C.FRAME_TX_TYPE]), encodePayloadWithFrames(tx, tx.frames.map((f) => encodeFrame(elide(f)))));
}

export function sigHash40(tx: FrameTx): Uint8Array {
  return shake256(sigHashPreimage(tx), 40);
}

export function sigHash(tx: FrameTx): Uint8Array {
  return sigHash40(tx).slice(0, 32);
}

/** `compute_tx_hash`: the 32-byte canonical signature hash itself. */
export function txHash(tx: FrameTx): Uint8Array {
  return sigHash(tx);
}

/** `keccak256(0x06 || payload)`: what peers announce and request. */
export function payloadHash(tx: FrameTx): Uint8Array {
  return keccak256(rawFrameTx(tx));
}

export interface Hashes {
  preimage: Uint8Array;
  sigHash40: Uint8Array;
  sigHash: Uint8Array;
  /** equal to sigHash */
  txHash: Uint8Array;
  payloadHash: Uint8Array;
}

/** All hashes at once, or the reason there are none. */
export function computeHashes(tx: FrameTx): Hashes | { error: string } {
  try {
    const preimage = sigHashPreimage(tx);
    const wide = shake256(preimage, 40);
    const sig = wide.slice(0, 32);
    return { preimage, sigHash40: wide, sigHash: sig, txHash: sig, payloadHash: payloadHash(tx) };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}
