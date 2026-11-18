# Review 065: adversarial, twenty-first round (after plan 036)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `0e52013`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (849). Review 064 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. a team's whole life under each pair of actors the skill lists, with plans 033 to 036's rules (stopped once by a network error and resumed; its coverage of A2+A4, A2+A6 and A8+A11 is thinner);
  2. the account side: PIN and OPRF, recovery, devices, account rotation, `secureAccount`, custody, `LocalKeyStore`, status and warnings, `leaveTeam`;
  3. the content layer (§7, streams, links, inboxes, submissions) and what the public API reports.

  Each deleted its throwaway tests (`zz-065a-*`, `zz-065b-*`, `zz-065c-*`); this session's `zz-065-repro` is deleted too; none remains.
- **Found sound:**
  - `remove` refusing the caller; owners in rotations kept or approved; approvals pinned to the newest listed version and hash and refused below any version held since version 1; writes catching up and checking the stored record; invite proofs only for `awaiting-approval` accounts, against the tip's owners;
  - every credential change needs a current credential (SP-25); `secureAccount` re-keys the teams it re-wrapped, a thief's unproven re-wrapped bundle stays `owner-rekey` (063 A holds); `openBundles` refuses duplicates; device wraps; no internals exported;
  - content: ids bound in AD or sealed contexts, parts bound to index and item, buffered reads all or nothing, chunk rules, manifest bounds, strict encodings, a draft closed while it seals (063 B holds), inbox keys wiped; fixed error messages.
- **Not checked:** the formal models; the browser adapter in a real browser; OPRF library internals; races between tabs; `TeamOwner` rotations holding team keys across awaits while `close()` runs; a line-by-line read of `stream.ts` and `cc1`.

## Findings

### A. A proven re-key copied while it waited for approval comes back after `secureAccount` when the server hides the new keys

- **Kind:** combined attack, wrong premise. **Severity:** high (A7 or A9 in the vault, with A2: after the remedy, the thief holds the new team key and, for an owner, the owner key, with no warning). **Disposition:** needs a decision.
- **Where:** a proven re-key (`rekey(teamId, { phrase })`, or `confirmRecoveryPhrase`'s re-keys) waits for an owner's approval; the thief copies it from the unlocked vault. `secureAccount` re-wraps every wrap that opens, the pending one included (`src/account/rotation.ts:35-48`), and re-keys to v3. The server leaves v3's wrap and keys out of lists: the session's newest bundle is the copied v2, held (`src/team/owner.ts`, `#holdsOwn`, `selfHeld`) and proven against the held keys' recovery key (`src/team/membership.ts:106-109`), so `reconcile` approves it (§6.9 step 2). A member's copied v2 is approved by the owner's `reconcile` the same way, the server hiding only the member's v3; the member's clean device shows `ready`, no warning, and `memberChanges` reports the re-key it expected.
- **Evidence:** reproduced here (`approvedRekeys: ["alice"]`, the copied v2 opens the v3 team key, `warnings()` → `[]`) and by reviewer 1 (owner and member cases). Once the server lists v3 again, v3 is proven against the held v2 and approved: the server chooses how long it lasts.
- **Variant (read, not run):** A9 in a session context holds pending bundles too (`ownKeys()`); with the TH-13 remedy (a proven `rekey`) hidden by A2, the copied pending bundle is approved the same way, with no account rotation involved.
- **Why not accepted:** §6.9 step 2, D-47 and SP-22's Limit say the older bundle an account-key holder made "carries no proof"; a bundle the user's own phrase proved, copied while pending, does. Review 063 A's fix closed the unproven class only.
- **Options:**
  1. **`secureAccount` re-wraps only the bundle a roster holds.** It verifies each team's chain from the vault's roots before the rotation (as `rekeyTeam` does after it) and re-wraps, per team, only the bundle the tip's roster holds; pending bundles are dropped, `secureAccount` re-keys anyway. Class: medium (a chain load per team before the rotation; a team whose chain fails is re-wrapped as today and reported failed). Product cost: none. Leaves the A9 variant (no rotation), accepted as below.
  2. **Accept and correct the premise.** A copied proven pending re-key returning while the server hides the newer one is A7 or A9 with A2; TH-12, TH-13 and SP-22's Limit name it, and D-47, §6.9 and §5.11 say "unproven or copied while pending". The integration guide: after `secureAccount`, check that the team's re-key was approved (`memberChanges` at the version `reconcile` reports, compared with the device's own `rekeyed`). Class: free. Product cost: none.
- **Recommendation:** option 1 for the rotation (the rotation is where the thief's copy is re-wrapped under the new account key, inside the remedy the user relies on), and option 2's text for the A9 variant.

### B. `discard()` before a streamed part is read encrypts that part under an all-zero key

- **Kind:** spec → code (integration call order: a cancel button). **Severity:** medium (anyone holding the ciphertext, A1 or A2, reads the part; the same in submission drafts, A10). **Disposition:** fix (small).
- **Where:** `addPartStream` (`src/content/draft.ts:62-69`) returns a lazy generator holding `#key` by reference; `streamEncryptChunks` calls `suite.streamPush(key)` on the first `next()` (`src/blocks/stream.ts:56`); `discard()` (`draft.ts:102-105`) wipes `#key` at once. The integration then uploads chunks encrypted under zeros.
- **Evidence:** reproduced by reviewer 3 (`streamDecrypt` with a zero key returns the plaintext); read here.
- **Fix:** the stream refuses to start once the draft is closed, and `discard()` during a stream wipes when the stream ends or is abandoned; a stream already past its header keeps its own state (§7.1, SP-18). Delta: none in the protocol. Class: small. Product cost: none.

### C. `leaveTeam` reads the bundles twice: the server alone makes a listed owner leave

- **Kind:** spec → code. **Severity:** low (availability: D-65's guard; a support restore undoes it, D-42). **Disposition:** fix (small, availability).
- **Where:** `currentOwners()` (`src/account/member-custody.ts:273-277`) opens the bundles for the owner check, then `leaveTeam` (`src/account/vault.ts:646-650`) opens them again for the deletes. A2 hides the wraps from the first listing only: the floor drops out of the roots, and on a device without a vault or local anchor a rolled-back chain from before the account owned the team passes the check.
- **Evidence:** reproduced by reviewer 2 (`left`, the live wraps deleted; rollback alone gives `TRUST_FAILURE`, an honest server `LAST_OWNER`).
- **Fix:** one listing for both. Class: small. Product cost: none.

### D. Text and accepted limits (edit only)

- **Kind:** missing threat, overclaim. **Severity:** low. **Disposition:** correct the text; accept where stated.
1. **A refused stale write exposes its item key at the old version** (A2 or A1 with A4): a session that hasn't seen a removal seals at version n, the server refuses, the retry wraps the same item key at n+1 (`src/team/session.ts:286-298`, D-37); the refused record, under the removed member's key, stays with the server. The same as a hidden rotation (TH-05): SP-06's Limit and TH-05 name it.
2. **A spliced recovery public key** (A7 or A9 with A11) reads as `rekey-needed`; the mismatch is found only when a phrase is typed and is forgotten on reload (`src/account/vault.ts:508-521`). D-56 accepts the keys; the integration guide says to answer `rekey-needed` with the phrase, and `recovery-key-mismatch` with `secureAccount`.
3. **A garbled recovery wrap** (A11, both fields) reads `recovery-key-mismatch` → `secureAccount`, which then says `WRONG_CREDENTIAL` for the right phrase: the integration guide names the PIN repair (`confirmRecoveryPhrase` with the PIN), as for a planted wrap (063 C).
4. **A seal reported failed may be stored** (a lost response, `STORE_ERROR`, then `STALE_VERSION` for the same id): `using.md` says `STALE_VERSION` after a failed seal of that id may be the caller's own item; a retry under a new id shares the item key (same content, low).
5. **`TeamSession.close()`** leaves `state` `ready`; later calls fail with `DECRYPTION_FAILED` or `MALFORMED_RECORD`. `using.md` names it; a plain `Error` after `close()`, as for a locked vault, is a hardening the fix plan may take. A `partStream` past its header keeps reading after `close()`.
6. **Stream sources must not reuse their buffers** (`ByteQueue` keeps references, `src/blocks/stream.ts:182`): the integration guide names it.

### E. Noted

- A planted PIN wrap over an absent one (A11, after a phrase-only `secureAccount`) reads `set-up`: TH-44, as 063 D noted.
- `OpenedItem` reports no version or author: §7.2 as written; TH-50.
- `createInvite` and `inviteAnchor` catch up to the local anchor only: §6.7, TH-38, as written.

## Stop rule

A is a combined attack on a wrong premise (a decision), B a small fix the action rule requires: no freeze candidate. C is availability and D text: done before the first release, not counted. Clean since 063: 064 only, and this review resets it.
