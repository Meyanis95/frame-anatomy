/**
 * The two hashes of a frame transaction.
 *
 * §Signature Hash — what signers sign:
 *   sig_hash_40 = shake256(0x06 || rlp(elided), 40),  sig_hash = sig_hash_40[:32]
 *   where every PROOF frame's `data` is replaced by the RLP list
 *   [claim, len(proof)]: the claim is committed, the proof only by its length.
 *   The first 32 bytes are NOT keccak(preimage).
 *
 * §Transaction Hash — what identifies the transaction:
 *   witness_hash = keccak(concat(keccak(proof) for each proof frame))
 *   tx_hash      = keccak(0x06 || rlp([sig_hash, witness_hash]))
 *
 * Both throw ClaimError when a proof frame's claim is malformed, exactly where
 * the spec's `claim_length` asserts: such a transaction has no signature hash.
 */
import { keccak_256, shake256 as nobleShake256 } from '@noble/hashes/sha3.js';
import { concatBytes } from './bytes';
import { claimLength, encodeFrame, encodeFrameWithData, encodePayloadWithFrames, type FrameTx } from './frametx';
import { encodeBytes, encodeList, encodeUint } from './rlp';
import { CONSTANTS as C, MODE } from './specs';

export function keccak256(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function shake256(data: Uint8Array, n: number): Uint8Array {
  return nobleShake256(data, { dkLen: n });
}

/** `0x06 || rlp(elided)`: the bytes that get hashed. */
export function sigHashPreimage(tx: FrameTx): Uint8Array {
  const frames = tx.frames.map((f) => {
    if (f.mode !== MODE.PROOF) return encodeFrame(f);
    const end = claimLength(f.data);
    const elidedData = encodeList([encodeBytes(f.data.subarray(0, end)), encodeUint(f.data.length - end)]);
    return encodeFrameWithData(f, elidedData);
  });
  return concatBytes(new Uint8Array([C.FRAME_TX_TYPE]), encodePayloadWithFrames(tx, frames));
}

export function sigHash40(tx: FrameTx): Uint8Array {
  return shake256(sigHashPreimage(tx), 40);
}

export function sigHash(tx: FrameTx): Uint8Array {
  return sigHash40(tx).slice(0, 32);
}

/** One keccak digest per proof frame, in frame order (an empty proof gives keccak("")). */
export function proofDigests(tx: FrameTx): Uint8Array[] {
  return tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => keccak256(f.data.subarray(claimLength(f.data))));
}

export function witnessHash(tx: FrameTx): Uint8Array {
  return keccak256(concatBytes(...proofDigests(tx)));
}

export function txHashPreimage(tx: FrameTx): Uint8Array {
  return concatBytes(new Uint8Array([C.FRAME_TX_TYPE]), encodeList([encodeBytes(sigHash(tx)), encodeBytes(witnessHash(tx))]));
}

export function txHash(tx: FrameTx): Uint8Array {
  return keccak256(txHashPreimage(tx));
}

export interface Hashes {
  preimage: Uint8Array;
  sigHash40: Uint8Array;
  sigHash: Uint8Array;
  proofDigests: Uint8Array[];
  witnessHash: Uint8Array;
  txHash: Uint8Array;
}

/** All hashes at once, or the reason there are none. */
export function computeHashes(tx: FrameTx): Hashes | { error: string } {
  try {
    const preimage = sigHashPreimage(tx);
    const wide = shake256(preimage, 40);
    return {
      preimage,
      sigHash40: wide,
      sigHash: wide.slice(0, 32),
      proofDigests: proofDigests(tx),
      witnessHash: witnessHash(tx),
      txHash: txHash(tx),
    };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}
