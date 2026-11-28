# Review 074: design, plan 041 (review 073's fixes)

Mode: `design`, with one fresh-context reviewer. Scope: [plan 041](../plans/041-review-073-fixes.plan.md) as drafted (`e3ff414`), against `docs/`, `src/` and `test/` at `7df16ff`. Read only; no spec or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (890).
- **Fresh-context reviewer:** given the proposal, `docs/`, `src/` and `test/` only. It ran six throwaway probes against today's code (`zz-074-probe`, deleted):
  - **T1:** `createTeam` on another device during the rotation's commit is lost: 073-C's motivation confirmed.
  - **T2:** a stored switch reported failed, after which the retry gives `RECOVERY_NOT_SET_UP`: 073-B's confirmed.
  - **T3:** a server that acknowledges the switch and drops everything except the version and the recovery wrap already yields teams failed and the device unregistered on today's success path.
  - **T4:** a planted local anchor makes `openTeam` `unverified` while `rekey` and `joinTeam` succeed, and an owner's anchor repairs it.
  - **T5:** an owner's `remove` in a session moves the local anchor to 3, and the vault anchor stays at 1.
  - **T6:** a session can create a well-formed device wrap with a made-up id at the current version.
- **This session:** the restart against A11's write rights, and a smaller rule (A).
- **What the proposal adds:**
  - in-memory state only: a snapshot, and the new key kept until the adoption check;
  - two fallbacks: a restart, and an adoption after `STORE_ERROR`;
  - a new root (the local anchor) in two operations;
  - no public API; `STALE_VERSION` and `TRUST_FAILURE` in new situations.
- **Found sound:**
  - **073-A's key copy in `part()`:** the reviewer's alternative, throwing the closed error after the await, would make a read already started fail. `partStream` completes it (review 069 B, `using.md`). The copy keeps the two alike.
  - **073-B's adoption:**
    - the check needs `wrappedRecoveryPublicKey` under a fresh random key only this batch carries, so A2 can pass it only with that batch, and has nothing older to replay;
    - a partly stored version adopted is today's "acknowledged but dropped" outcome (T3, TH-28);
    - another device's switch to a + 1 has its own key, so the check fails and `STORE_ERROR` is rethrown;
    - notes for execution: keep the new key until the check, and parse the wrap at a + 1.
- **Not checked:** `recover()` racing a rotation; how split layouts wire `anchors`.

## Findings

All findings are about the proposal; none is an attack on the current code beyond review 073's.

### A. The restart spends a second PIN evaluation automatically

- **Kind:** wrong claim (the plan, against §5.1). **Severity:** medium: a rotation with `newPin` can end `PIN_RATE_LIMITED` where the first pass would have succeeded, and rule 7 of `AGENTS.md` is broken. **Disposition:** change the design.
- **Where:**
  - starting over re-runs `pinWrap`, an `enroll` evaluation (`src/account/unlock-methods.ts:84-95`);
  - §5.1: an evaluation "is never retried automatically";
  - A2 forces the restart by serving two different listings, and A11 does it by writing at version a during the window.
- **Evidence:** read from the code (the reviewer's finding 1).
- **Design change:** no restart. Do the slow and credential work first and the listing last (see the revised design).

### B. The restart doesn't cover what `secureAccount` reads before `rotateAccount`

- **Kind:** wrong claim (the plan). **Severity:** low-medium. **Disposition:** change the design.
- **Where:** `typedPhrase`, `accountTeams` and `#refuseCurrentPin` run before the proposed snapshot (`src/account/vault.ts:507-518`):
  - a PIN wrap changed meanwhile is never compared, and the PIN refusal (SP-19, §5.11) was checked against the old wrap;
  - a team left meanwhile stays in the first listing, and is reported failed with `NOT_GRANTED`.
- **Evidence:** read from the code.
- **Design change:** the credential check reads the PIN and recovery wraps at the start of the vault method, and compares them again right before the switch.

### C. Device wraps in the snapshot give a session a cheap lever, and honest devices false restarts

- **Kind:** forgeable input. **Severity:** low.
- **Actors:** A11 alone writes a well-formed device wrap with a made-up id (T6). Honest devices register, or upgrade a PIN wrap on unlock (§5.4), at version a.
- **Disposition:** change the design.
- **Where:** rule 5 (`docs/scope.md`) lets the account's session create account key wraps at the current version.
- **Compared with today:** A11 can already block a rotation by replacing the recovery wrap (TH-46). But churn leaves nothing a restore repairs, and only ending the session stops it. `secureAccount` assumes other sessions are ended (§5.11); `rotate` doesn't.
- **Design change:** other devices are cut by design (D-10), so their wraps stay out of any comparison. Only the PIN and recovery wraps, the credentials a concurrent change must not lose, are compared. A11 can already replace those.

### D. Three listings let the server pass the comparison with a build from another listing

- **Kind:** forgeable input. **Severity:** low.
- **Actors:** A2 alone serves L1, then L2, then L1.
- **Disposition:** change the design.
- **Where:** the proposal lists for the snapshot, for the build (`openedWraps`) and for the re-read.
- **Design change:** one listing, the last read before the switch, which the build uses: the pattern of "one listing for the check and the deletes" (`vault.ts:752`).
  - The residual window between that listing and the switch applying loses an honest concurrent write too, not only a server-timed one. The text says so.

### E. The local anchor as a root for `rekey` and `joinTeam` hands A9 and A7 a lever against the remedy

- **Kind:** hardening with a cost (the plan). **Severity:** low-medium.
- **Actors:** A9 or A7, who can write local storage.
- **Disposition:** drop plan 041's 073-E fix, and accept 073-E with 073-D.
- **Where:**
  - A planted local anchor already fails `openTeam` on that device (T4, `src/team/load.ts:24-28`).
  - As a root of `rekey` it would also fail `secureAccount`'s re-keys there, and as a root of `joinTeam` a proven invite join, which has no owner-anchor bypass (SP-24).
  - In a split layout the vault never sees the session's anchor, so the root gives nothing.
- **Weighing:** 073-E is a combined attack (A4 with A2) in the same window as 073-D. The fix closes it by adding a new availability lever for one actor against `secureAccount` and invite joins. The direction guide rules that out for a combined finding.
- **Instead:** 073-D's text covers the window: after an owner change, open the team through the vault before adding a device, re-keying or securing the account. 073-E is accepted with it, and its residual row extended.

### F. The id checks miss two calls; two choke points cover them all

- **Kind:** spec → code (the plan). **Severity:** low. **Disposition:** change the design.
- **Where:**
  - `shareLinkKey(itemId)` and `replaceInbox(inboxId, …)` pass caller ids unchecked too (`src/team/session.ts:211`, 250);
  - `#fetchItem` (`session.ts:265`) and `fetchInbox` (`src/content/inbox.ts:35`) are the choke points;
  - `submissionId` in `openSubmissionRecord`, and `teamId` and `itemId` in `openSharedItem` (`src/content/link-client.ts:32`), are the rest.
- **Design change:** `checkId` at those four places, which also keeps malformed ids from reaching the store port.

## Revised design (for plan 041's 073-C)

1. **At the start of `rotate` and `secureAccount`,** before `typedPhrase`, `#refuseCurrentPin` or any evaluation, the vault reads the PIN and recovery wraps at version a (`get`): the credential snapshot.
2. **Slow work first, as today:** the phrase check, the PIN refusal, `pinWrap` (one evaluation), and the recovery and device wraps under the new key.
3. **Last, right before the switch:**
   1. re-read the PIN and recovery wraps; if either differs from the snapshot, `STALE_VERSION`, with nothing written. The user's retry re-runs everything, so a phrase replaced meanwhile then gives `WRONG_CREDENTIAL`;
   2. list the `member-keys-wrap` records at a, once;
   3. re-wrap them, with no await in between;
   4. read the local device;
   5. commit.

   The window is one round trip: an honest write in it is still lost, and a server can widen it (accepted, documented).
4. **No restart:** no second evaluation, no new error path besides `STALE_VERSION`, and device wraps are never compared.

This keeps the user's decision (re-read the account's records right before the switch), with the restart replaced by a late single listing and a credential comparison.

Delta: two `get`s, one comparison, and the listing moved. Class: small.

## Stop rule

No finding the action rule says to fix in the protocol: every finding concerns the proposal. The count stays as review 073 left it: none clean since 073. After plan 041, its `change` review, then an `adversarial` review.
