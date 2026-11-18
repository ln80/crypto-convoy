# Review 063: adversarial, twentieth round (after plan 035)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `8dc3a5b`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (846). Review 062 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. a team's whole life under each pair of actors the skill lists, with plans 033 to 035's rules;
  2. the account side: PIN and OPRF, recovery, devices, account rotation, `secureAccount`, custody, `LocalKeyStore`, status and warnings;
  3. the content layer (§7, streams, links, inboxes, submissions) and what the public API reports.

  Each deleted its throwaway tests (`zz-063a-*`, `zz-063b-*`, `zz-063c-*`); none remains.
- **Found sound:**
  - no actor alone makes clients accept a version no current owner signed; `verifyChain`; a rotation's stored-record check; writes, rotations, invites and anchors catching up; retired keys refused from every roster; `remove([self])` refused;
  - streams: truncation, a missing or early final chunk, trailing bytes, reordering, parts moved between indexes, items, submissions and teams; buffered reads all or nothing; `maxBufferedSize` before the fetch;
  - credential checks (`changePin`, `confirmRecoveryPhrase`, `rotate`, `secureAccount`), the PIN wrap's `kdf` in its AD, key ids pinned before evaluation, local stores only advancing;
  - no raw key reaches the application (D-15); fixed error messages.
- **Not checked:** the formal models; the browser adapter in a real browser; fuzz bounds; a malicious OPRF operator; races between tabs beyond reading the lock code.

## Findings

### A. After `secureAccount`, hiding the new wrap as well as the new keys brings a thief's re-wrapped keys back

- **Kind:** combined attack, wrong premise. **Severity:** high (A2 with A7, A9, or A8 and A11: after the remedy, the thief holds the team's owner key and every later version, with no warning). **Disposition:** fix; needs a decision (product cost).
- **Where:** a thief with the account key publishes keys v2 with their wrap; `secureAccount` re-wraps every wrap that opens (§5.11, `src/account/rotation.ts:35-48`) and re-keys to v3. The server then leaves v3's `member-keys-wrap` and `member-keys` out of lists: `openBundles` builds the session from the list (`src/account/member-custody.ts:28-49`), so the session holds v2 and v1, and v2 is its newest bundle; `#holdsOwn` and `selfHeld` (`src/team/owner.ts`) accept it, and `reconcile` approves it as the caller's own re-key. `foreign-member-keys` doesn't fire: the thief's keys have a wrap that opens.
- **Evidence:** reproduced here and by reviewer 1: held `[[2,"none"],[1,"none"]]`; `reconcile` → `{ rotatedTo: 3, approvedRekeys: ["alice"] }`; `warnings()` → `[]`.
- **Why not accepted:** D-47 and §6.5 step 3 (plan 035) say re-wrapped keys "can't come back when the server hides the new ones"; plan 035's test hid only the keys record, after the session already held v3.
- **Options:**
  1. **Possession needs a proof for `reconcile`.** `reconcile` approves the caller's own re-key only when it is held *and* proven by the recovery key of the keys held (§4.2); an unproven own re-key is `owner-rekey`, approved by hand with `approve` after comparing the handle (AS-06). `secureAccount`'s re-keys are proven, so D-47's purpose stays. Delta: one condition. Class: small. Product cost: an owner's re-key without the phrase needs one click.
  2. **`secureAccount` re-wraps only keys a roster held.** It loads each team's chain before rotating and drops bundles no roster ever held. Class: medium (a chain load per team, before the rotation; failures to place). Product cost: none.
- **Recommendation:** option 1: it closes the class (any held, unproven own bundle the server can promote), not only this path, for one condition.

### B. Two concurrent `seal()` calls on one draft both report success

- **Kind:** spec → code (integration misuse: a double click, a retry). **Severity:** medium-low (the server reads the second item's manifest, part `meta` included, or two items share one item key, so a link to one opens the other; the call reports success). **Disposition:** fix (small).
- **Where:** `Draft.seal` (`src/content/draft.ts:108-115`) checks `#open()`, then awaits the session's catch-up and key before sealing; the first seal's `discard()` wipes `#key`, so the second wraps a zeroed buffer, or both use the same key. `addPart` during a pending seal is also accepted, and lands in the item or not by timing.
- **Evidence:** reproduced here (`["ok","ok"]`) and by reviewer 3 (with a delayed anchor read: the second item under an all-zero key, its part `DECRYPTION_FAILED`).
- **Fix:** a draft is closed synchronously when `seal` starts; a second `seal`, `addPart` or `discard` then throws, and a failed seal that the caller may retry (`STALE_VERSION` only after its own retry) leaves it discarded, as today (§7.1). Delta: none in the protocol. Class: small. Product cost: none.

### C. Text and accepted limits (edit only)

- **Kind:** missing threat, overclaim. **Severity:** low. **Disposition:** correct the text; accept where stated.
1. **Leaving drops the anchors:** `leaveTeam` deletes the local and the vault anchor (`src/account/vault.ts:656-657`), so a re-join without an invite on that device is a first contact. TH-04 names it.
2. **A planted recovery wrap on an account that never set one up** (A11 alone): `status().recovery` reads `set-up`, the warning is `recovery-key-mismatch` with `action: "secureAccount"`, which the user can't run without a phrase; `createTeam` fails with `DECRYPTION_FAILED`. The PIN repair (`beginRecoverySetup`, `confirmRecoveryPhrase` with the PIN) clears it. Accepted, as TH-44's planted PIN wrap: the integration guide says to answer `recovery-key-mismatch` with the PIN setup when the user never confirmed a phrase.
3. **`close()` while `part()` awaits its fetcher** reports `DECRYPTION_FAILED` (the key was wiped): the integration guide says a closed item's pending reads fail, and not to read that error as tampering then.

### D. Noted

- A garbled `wrappedAccountKey` in the recovery wrap reads as a wrong phrase, with no warning (D-56's amendment); a residuals review should weigh it for accounts without a PIN (D-40).
- `rotate({ newPhrase })` replaces the phrase without the type-back of `beginRecoverySetup`; it needs the current phrase, so it gives nothing `confirmRecoveryPhrase` doesn't.
- A planted `pin-not-set-up` clearing after a phrase-only `secureAccount` is TH-44 (059 F), as written.
- Unconfirmed: a retry's reload failing trust may report `STALE_VERSION` rather than `TRUST_FAILURE` (`src/team/session.ts:292-295`); `state` shows it. Not reproduced.

## Stop rule

A is a fix the action rule requires (and a decision), B a small fix: no freeze candidate. Clean since 061: 062 only, and this review resets it.
