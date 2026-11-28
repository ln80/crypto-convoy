# Review 083: change, `cc1` and `stream.ts` line by line

Mode: `change`, in this session. Scope: `src/suites/cc1/index.ts`, `sodium.ts`, `small-order.ts`, and `src/blocks/stream.ts`, at `b49ab50`, against protocol §2, §3.4, §5.2 and §5.10 (the audit brief's areas 1 and 3: "a line-by-line read of `stream.ts` and `cc1` is still open"). Read only; one throwaway test, deleted.

Context: Wycheproof vectors and the Go cross-check of the vectors are deprioritised (the user's decision, 2026-11-28): a `cc2` suite with post-quantum signatures (ML-DSA) is planned once libsodium supports it, so cc1 gets a read, not a vector campaign.

## Checked, line by line

| Area | What was read | Result |
| --- | --- | --- |
| Sizes, `expectSize`, `expectLive` | Every libsodium call's input sizes; the zero checks of plan 040 on `aeadEncrypt`, `streamPush`, `sign` (seed half) | Sound. Decrypt-side calls take no zero check, by design (review 071 A). `encryptionPublicKey` and `signingKeyPair` take none either: every caller derives from a fresh seed, a link's seed under an owner's ticket, or an opened bundle checked by `openedWraps` |
| `equal`, `wipe`, `isZero` | `memcmp` length guard, `memzero` on views | Sound |
| AEAD | Nonce and tag sizes, `null` nsec, every failure mapped to `DECRYPTION_FAILED` | Sound |
| Sealed box | Low-order public keys refused before `crypto_box_seal`; `sealOpen` sizes | Sound |
| Ed25519 | `verify`: S < L, A a valid point, R not small order, then libsodium's own checks; lengths first | Matches §2's strict rules. A non-canonical R never matches the recomputed one |
| Small-order lists | The seven 255-bit encodings of each list, compared with bit 255 cleared, constant time | Match libsodium's blocklists |
| BLAKE2b | Key length 16 to 64, output 32 | Sound |
| Argon2id | Integer bounds before `crypto_pwhash` | Sound; the 1 GiB allocation question stays in area 1 |
| POPRF | Public key validated at settings load (`vault.ts:124`); `blind` and `finalize` errors mapped; the proof verified by `finalize` | Sound |
| Phrase | `generateRecoveryPhrase` wipes its entropy; `recoverySeed` normalises | **A** |
| `streamEncrypt`, `streamEncryptChunks` | One encoding per plaintext: both hold the last chunk back the same way (an exact multiple ends with a full FINAL chunk; empty only as the whole stream) | Sound |
| `ChunkReader` | Order by the secretstream state; `TAG_PUSH` and `TAG_REKEY` refused; early FINAL and missing FINAL refused; full chunks before the last; an empty FINAL only alone (052 D) | Sound |
| `streamDecrypt` | Header length, piece boundaries, every message wiped in `finally` after `concat` copied it | Sound |
| `streamDecryptChunks` | Size bound before hashing, hash checked before the final piece, nothing after FINAL | Sound; earlier pieces are yielded before the hash check, as documented |
| `ByteQueue` | `take` never asked for more than it holds; held references to the source's buffers | Buffer reuse already documented (review 065 D, `using.md`) |
| Plaintext copies | `streamEncryptChunks` copies each chunk out of the queue and never wipes the copy | **B** |

Not checked: libsodium and `@noble/curves` themselves; timing of the JavaScript paths (area 8).

## Findings

### A. A phrase typed with capitals is refused at recovery, though its confirmation ignores case

- **Kind:** spec → code. **Severity:** low (availability): no attacker; a user who recovers on a phone that capitalises the first word gets `WRONG_CREDENTIAL` and may believe the phrase lost.
- **Where:** `src/suites/cc1/index.ts:280-286` (`recoverySeed`: NFKD, trim, whitespace, no case folding); `src/account/recovery.ts:29` (the confirmation compares with `toLowerCase()`); protocol §5.2 step 1 ("as BIP-39 requires (NFKD)") against §5.10 step 2 ("case and whitespace ignored").
- **Evidence (reproduced):** a throwaway test: `cc1.recoverySeed(phrase)` succeeds, the same phrase with its first letter capitalised throws `WRONG_CREDENTIAL`. The unit test meant to cover it (`test/unit/suite-cc1.test.ts:99`) passes `phrase.toUpperCase().toLowerCase()`, which is the phrase itself.
- **Disposition:** fix. Fold case in `recoverySeed` after NFKD, and say so in §5.2 step 1. The English wordlist is lowercase, so every phrase accepted today derives the same seed: no vector or stored data changes; readers only accept more. Make the unit test use a capitalised phrase. **Budget:** Free. Edit only.

### B. `streamEncryptChunks` leaves its plaintext chunk copies unwiped

- **Kind:** hardening. **Severity:** none (best-effort memory hygiene, D-21; `streamDecrypt` wipes its own).
- **Where:** `src/blocks/stream.ts:69` and `:71`: `queue.take(...)` copies plaintext into a new array, which `push` encrypts and drops.
- **Evidence (read).**
- **Disposition:** fix: wipe each taken chunk after it is pushed. **Budget:** Free. Edit only.

## Edit only

A and B.

## Resolution

A and B fixed in the same branch; the unit test fails without A's fix. `npm test` 920 passed.

## Verdict

No protocol finding; nothing the action rule counts (A is availability). The freeze count is unchanged. The audit brief's areas 1 and 3 are marked read line by line (review 083).
