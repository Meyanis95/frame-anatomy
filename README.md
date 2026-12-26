# frameanatomy

Every byte of an [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction (type `0x06`), decoded, checked and hashed in your browser.

Paste a raw transaction and see what each byte means, which rules it passes or fails and why, how its gas adds up, and what gets signed. Inspired by [dmarman/sha256algorithm](https://github.com/dmarman/sha256algorithm).

## Which EIP-8141

The EIP is a draft that changes often. This tool implements exactly one version of it:

**EIP-8141 at commit [`ab15ef2`](https://github.com/ethereum/EIPs/blob/ab15ef231550cb202792fa99e16e821ba10fbc7b/EIPS/eip-8141.md) (2026-12-24).**

Transactions built for other versions may not decode, or may be judged differently. The pin, and every constant, lives in `src/core/specs.ts`. Nothing here depends on a client implementation or on any other EIP's draft text.

In this version a transaction is:

```
0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes])

frames = [[mode, flags, target, [execution, state], value, data], ...]
fees   = [max_fee, max_priority_fee_per_gas]
```

Signatures are not a separate list. They travel in `PROOF` frames, whose `data` is a claim (`key`, `msg`) followed by the proof, and whose `target` is the verifier.

## What it shows

One screen, one stepper. The raw bytes stay on the left; the right side walks the transaction through eight stages, one small step at a time (`←` `→` to step, space to play). Each step says what happens in plain words, lights the bytes involved, links to its section of the pinned spec, and lists the rules decided there.

1. **Bytes.** The type byte, the explicit sender, replay protection, the frames (one colour each, kept for the whole walk), the fees.
2. **Structure.** Envelope and frame constraints: what a node can reject just by reading.
3. **Signature hash.** Each proof is cut out and replaced by its 4-byte length, its frame flagged as elided, then SHAKE256 to 40 bytes.
4. **Proofs.** Each claim (`key`, `msg`, proof), and the secp256k1 verifier run step by step.
5. **Frames.** Frame by frame, with the two switches `sender_approved` and `payer`, atomic batches, the default-code operations (set-delegate, set-key, vouch), and where the validation prefix ends.
6. **Gas and fees.** Intrinsic gas term by term, both gas dimensions, the calldata floor with its lower rate for protocol-verifier proofs, the EIP-7825 and EIP-8037 caps, and the single `max_fee` budget once you enter base fees.
7. **Transaction hash.** It is the signature hash, so same-length proofs can be swapped without changing it; the payload hash names the exact bytes between peers.
8. **Verdict.** Public-mempool policy, which admits only senders that approve and pay in one frame, optionally deploying their own account first (kept apart from consensus: failing it means not propagated, not invalid), what only a node can check, and every rule in one list.

A transaction that breaks a consensus rule stops the walk at the step where a node would reject it. The gallery has the EIP's own examples as real, signed bytes, and a set of transactions that each break exactly one rule.

Two tools sit outside the walk: **edit the transaction** (paste bytes, or a form that re-encodes on every edit, with public demo keys that re-sign) and **bytecode scan** (static scan of pasted runtime code against what the public mempool allows in the sender's `VERIFY` frame or in the initcode of a deploy frame, or the pure context a contract verifier runs in).

Steps are deep-linkable: `#example=sponsored&step=frames.3`.

## What it does not judge

A frame transaction's validity depends on chain state and on running account code. This page never guesses those. Such rows are marked `node` and say what a node would look up.

- Anything stateful: nonce, balances, whether a `VERIFY` frame's code actually calls `APPROVE`, contract verifiers, the expiry deadline against the clock, mempool trace rules.
- **Keyed accounts.** Whether the sender is delegated to the default code, and which verifier and key its storage holds. The default-code rows are worked out for an account without code and say what changes for a keyed one.
- **leanSPHINCS signatures.** The input shape is checked; the signature is not verified. Those rows are marked `unver.`.

## Why trust the bytes

- The codec and the hashes reproduce all 13 of the EIP's own hash vectors (`fixtures/transaction-hash-vectors.json`, copied from `assets/eip-8141/` at the pinned commit): signing preimage, signature hash, 40-byte signature hash, transaction hash, payload hash, elided proof data, resolved claims.
- The EIP's mixed signature vector (`fixtures/mixed-signatures.json`) decodes, hashes and resolves its claims as listed, and its secp256k1 proof verifies.
- The byte counts the EIP works out in its Data Efficiency section (258, 262, 397, 395 and 426 bytes, and the per-frame sizes) come out of the codec.
- Gas is checked against a transaction worked by hand in `src/core/core.test.ts`.

## Develop

```bash
pnpm install
pnpm dev      # dev server
pnpm test     # 203 tests
pnpm build    # typecheck + static build in dist/
```

No backend and no network requests. The demo private keys in `src/core/build.ts` are public: never fund their addresses.

## Updating to a newer draft

1. Read the diff of `EIPS/eip-8141.md` since the pinned commit.
2. Update `src/core/specs.ts` (pin and constants), then the code the diff touches: `frametx.ts` (encoding), `hashes.ts`, `gas.ts`, `rules.ts`, `verifiers.ts`, `scan.ts`.
3. Replace the two files in `fixtures/` with the new copies and run the tests.

## License

MIT.
