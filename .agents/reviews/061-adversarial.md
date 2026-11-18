# Review 061: adversarial, nineteenth round (after plan 034)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `6dd5fd5`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (841). Review 060 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. one team's whole life under each pair of actors the skill lists, with plans 033 and 034's rules;
  2. owner authority: who can make a version members accept, recovering from an owner key compromise, invites from the owner's side;
  3. what the library reports against what happened: every return value, state, report and warning, the guides' duties, and each property's tests against its claim.

  Each deleted its throwaway tests (`zz-061a-*`, `zz-061b-*`, `zz-061c-*`); none remains.
- **Found sound:**
  - no actor alone makes clients accept a version no current owner signed; `verifyChain`'s owner, roster and key rules; reports diff by account and keys hash, from the lowest root;
  - plan 034's rules: a rotation checks the stored record and catches up (`STALE_VERSION`, re-planned by `reconcile`); writes catch up; keys below a held version refused; the §4.3 duplicate check; `secureAccount`'s re-wrapped teams;
  - `LocalKeyStore` advancing in both adapters, Web Locks included; the receiver and the transfer floor;
  - no raw key reaches the application (D-15); the vault/session split (D-03); fixed error messages.
- **Not checked:** the formal models; the OPRF and PIN paths in depth; streams and part references; fuzz bounds; a splitting store for C-3 below.

## Findings

### A. After `secureAccount`, an owner's own `reconcile` approves a thief's re-wrapped keys when the server hides the real ones

- **Kind:** combined attack, wrong premise. **Severity:** medium (A2 with A7, or A9 in the vault's context: after the remedy, the thief holds the team's owner key and its current key). **Disposition:** fix (small).
- **Where:** a thief on the owner's unlocked device runs `rekey` (unproven keys k+1, with their wrap). `secureAccount` re-wraps every wrap that opens (§5.11, `src/account/rotation.ts:35-48`) and re-keys to k+2. The server then leaves k+2 out of lists: the consecutive history ends at k+1, which reads as the owner's newest; `selfHeld` holds k+1 (`src/team/owner.ts:260-265`), so `planReconcile` approves it as the caller's own re-key (`src/team/membership.ts:193-195`).
- **Evidence:** reproduced by the reviewer: `{ rotatedTo: 3, approvedRekeys: ["alice"] }`; version 3's owner list carries the thief's signing key, and the thief's copied encryption key opens it; `warnings()` is empty.
- **Why not accepted:** D-47 says a device thief "already holds the owner key, and `secureAccount` cuts them out"; §5.11 step 3 limits the re-wrapped bundles' window to failed teams. Review 057 A's guard covers versions below the held one, not above.
- **Fix:** the caller's own keys are approved only when they are the newest bundle its session holds (§6.9 step 2, D-47): an older bundle the session still holds, re-wrapped or not yet cleaned up, is never approved by possession. Delta: one comparison. Class: small. Product cost: none.
- **Non-owner variant:** owners see a member's thief-made k+1 as `rekey-awaiting-approval`, proof `none`, right after the member secured the account. A human approval is AS-06; the integration guide says to compare the keys handle with the member's own device after `secureAccount`.

### B. An owner re-admits an `outdated` account with keys it retired, when the server hides the newer record

- **Kind:** spec → code. **Severity:** low to medium (A2 with whoever holds the retired keys: they read every new version; the member stays `pending`). **Disposition:** fix (small).
- **Where:** review 057 A's guard compares a handle with the current holders only (`src/team/owner.ts:225-226`, `:240-243`); the rosters of older versions, already loaded for `heldBefore` (`:249-257`), pin the newer keys.
- **Evidence:** reproduced by the reviewer: bob re-keys K1 to K2 (approved), bob's vault deletes K1's wrap, alice removes bob, the server hides bob's K2 record from alice's lists; the overview shows bob `outdated` with K1, and `approve` seals the new version to K1.
- **Fix:** the snapshot and `#reviewedKeys` take the highest version each account held in any roster of the loaded chain, not only the current one: a listed newest below it is `key_mismatch` (§6.8, §6.9). Delta: one maximum over rosters already loaded. Class: small. Product cost: none.

### C. A session alone hides `foreign-member-keys` by deleting the recovery wrap

- **Kind:** forgeable input. **Severity:** low to medium (A11 alone: the theft signal becomes a routine "set up recovery" prompt, and following it re-keys every team unproven, after which the warning never returns). **Disposition:** fix (small).
- **Where:** `warnings()` returns early when the recovery wrap is absent (`src/account/vault.ts:502`), dropping `foreign-member-keys` and `pin-upgrade-failed` (TH-51's alarm). A session may delete the account's own private records (server contract rule 3).
- **Evidence:** reproduced by the reviewer: after the delete, `warnings()` is `[recovery-not-set-up]`; after `confirmRecoveryPhrase` with the PIN, it is empty.
- **Fix:** `warnings()` adds `recovery-not-set-up` to the other warnings, never instead of them (§5.6). Delta: none. Class: small. Product cost: none. Text: the integration guide reads `recovery-not-set-up` on an account that had recovery as a sign of a session thief (TH-46).

### D. `createInvite()` and `inviteAnchor()` don't catch up to the device's anchor

- **Kind:** combined attack, wrong premise. **Severity:** low to medium (A2 with a removed owner's key, A4 or A6: a link made after a removal is rooted below it, so the joiner can be shown the removed owner's fork; used as a repair anchor, it drops a device below the removal). **Disposition:** decision needed.
- **Where:** `createInvite` (`src/team/owner.ts:77-90`) and `inviteAnchor` (`src/team/session.ts:148-152`) take the session's version, which writes and rotations now check against the device's anchor first (review 059 B).
- **Evidence:** reproduced by the reviewer: one context removed carol (local anchor 3); a stale context of the same device made an invite and an anchor at version 2.
- **Why not accepted:** TH-38 and §6.7 accept the fork for "a joiner with an invite made before the removal"; this one was made after it, on a device that verified it.
- **Options:**
  1. **Catch up first.** Both become async and catch up as writes do (§6.4). Small: one port read. Cost: a small API change (`await`) for integrations, before the first release.
  2. **Accept and document.** The integration guide says to make links and repair anchors from a session opened just before. No code.
- **Recommendation:** option 1: it keeps "a link made after a removal is rooted above it" true by construction, for the price of an `await`.

### E. `owner.remove([self])` reports success without removing anyone

- **Kind:** spec → code. **Severity:** low (no attacker; a false report). **Disposition:** fix (small).
- **Where:** `remove` (`src/team/owner.ts:135-139`) passes a keep list without the caller, and `#rotate` always keeps the caller: a version is written and `{ rotatedTo, approved: [] }` returned. Removing another owner is refused (`MALFORMED_RECORD`).
- **Fix:** `remove` refuses the caller's own id (`MALFORMED_RECORD`), before anything is written; leaving is `leaveTeam` (§6.6, §9).

### F. Text and accepted limits (edit only)

- **Kind:** overclaim, missing threat. **Severity:** low. **Disposition:** correct the text; accept where stated.
1. **`using.md` contradicts the other docs:** its "Approve someone" row skips the out-of-band check for a `recovery` proof on any re-key; an owner's re-key never counts (§6.9, SP-23 Limit, integration guide). A8 with A2 or A11 would take the owner key.
2. **A ticket revives:** it stops verifying while its issuer is off the owner list, and proves again if that owner is named again with the same keys (`ticketSigner` checks current owners only). Accepted: key hierarchy, TH-43, SP-24, D-68 say so; a stepped-down owner whose links leaked re-keys before being named again.
3. **One owner's two devices:** TH-38's two-owner write also holds for one owner with two devices or contexts, a single-owner team included: the server alone serves one device without the other's rotation. Accepted in TH-38's text.
4. **Catching up is per store:** §6.6 step 1 and §7.1 say "this device's anchor"; in a split layout each context's store holds its own. Text: "this context's store".
5. **A phrase replacement can't report a team it doesn't see** (`confirmRecoveryPhrase`, A2 with A8): accepted (TH-05); §5.10 and the integration guide say to compare the reported teams with the product's list and re-key a missing one with `rekey(teamId, { phrase, oldPhrase })`.
6. **An owner approving another owner's unproven re-key** gives whoever published it the owner key: TH-04's unproven-approval line names owner authority.

### G. Noted

- `callPort` passes a `StoreConflictError` from a read through untyped, and maps a store's `RateLimitedError` to `PIN_RATE_LIMITED` (`src/ports.ts:195-203`), as documented; integrations map only the OPRF's rate limit to it.
- A removed member's session reads `pending`, as §9 defines it.
- The rotation's de-duplication keeps the first of duplicate wraps; an older one first carries an older floor (D-52's accepted older wrap).
- A planted high local anchor is sticky now that setters only advance: availability, repaired with an owner's anchor (D-54).
- The repair's two steps (review 058 A).

## Stop rule

A, B, C and E are fixes the action rule requires, and D needs a decision: no freeze candidate. Clean since 059: 060 only, and this review resets it.
