# Review 076: adversarial, twenty-fifth round (after plan 041 and review 075's fixes)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `3dd0d29`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (902). Reviews 074 and 075 were clean: a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Pre-pass in this session** (`3dd0d29`):
  - the OPRF and PIN key path, which review 073 hadn't covered: sound;
  - plan 041's rotation under A2 and A11 alone: availability only;
  - the read-then-write windows of review 073's class: nothing beyond the accepted ones;
  - one sentence added to the integration guide: a session left running holds a rotation at `STALE_VERSION`.
- **Lenses:**
  1. the account side: the new rotation, `secureAccount`'s partial failures, credentials, devices, the OPRF path;
  2. a team's whole life under each pair of actors the skill lists;
  3. split layouts with three or more contexts, and the content layer.

  Each reviewer deleted its throwaway tests (`zz-076a-*`, `zz-076b-*`, `zz-076c-*`); none remains.
- **No one-actor attack found.** Under each actor alone, the reviewers traced and found holding:
  - credential changes need a current credential (SP-25), and the adoption can't be forged;
  - the chain rules, the owner and signer checks, approvals pinned to the reviewed keys, removals checked against the stored record, invite proofs, and `reconcile`'s rules;
  - item, manifest, part, inbox and submission bindings; all-or-nothing reads; key copies across awaits in `part`, `partStream`, `addPartStream`, `#withTeamKey` and the seals;
  - the receiver's checks against published keys.
- **Not checked:**
  - Web Locks between real tabs;
  - BYOB stream readers;
  - `setOwners` with malformed lists;
  - a server that accepts writes at a retired account version;
  - `secureAccount` with receivers open.

## Findings

Every finding needs two actors, a lost response, or the integration's own concurrency.

### A. A draft whose seal failed takes new parts and another id: two items share one key, and the server defeats the check `using.md` asks for

- **Kind:** combined attack, wrong premise (review 065 D's acceptance). **Severity:** medium: a removed member reads content written after the removal.
- **Actors:** A2, which stores the seal, drops the reply and hides the item when the integration checks, with A4 (a removed member who held the first item's version).
- **Disposition:** fix (small), for the reasons under "Stop rule".
- **Where:**
  - `Draft.seal` leaves the draft open after any failure (`src/content/draft.ts:87-105`), and `#next` lets it take new parts (`draft.ts:120-126`).
  - `using.md` accepts two items with one key and asks the integration to open the first before sealing again under another id. A2 serves it as absent then (`STORE_ERROR`), and serves it later.
- **Evidence:** reproduced by reviewer 3:
  1. bob holds v2;
  2. alice's seal of item-1 is stored, then `STORE_ERROR`;
  3. `openItem("item-1")` is served null;
  4. `remove(["bob"])` moves the team to v3;
  5. the same draft takes a part and seals item-2 at v3;
  6. bob's `shareLinkKey("item-1")` gives the draft's key, which opens item-2's new part.

  This contradicts the key hierarchy's rule that content written after a rotation never uses a key a removed member could hold.
- **Fix:**
  - after a failed seal, the draft accepts no new part or reference, and seals again only under the same id;
  - a stored first seal then makes the retry `STALE_VERSION` (id taken), with the same parts under the same key, so nothing new is under it;
  - `using.md`: retry under the same id, or `discard()` and start a new draft.
  - Delta: one state (`failed`) and two checks. Class: small. Product cost: an integration retrying under another id must start a new draft.

### B. A team rotation that was stored but ended in an error other than a trust failure leaves the session writing under teamKey_n

- **Kind:** combined attack, overclaim (§6.6 step 6, review 057 C). **Severity:** medium.
- **Actors:** A2 (stores n+1, then fails the reply or the reload's listing, and accepts a write at n, breaking rule 6) with A4 (the removed member).
- **Disposition:** fix (small).
- **Where:**
  - `#rotate`: `commitTeam` throws `STORE_ERROR` (`src/team/owner.ts:382`), or `core.reload()` throws (`owner.ts:386`, `src/team/session.ts:366-371`: `#load` catches only `TRUST_FAILURE`);
  - the rollback and conflict checks (`owner.ts:389`, 393) are skipped, and `advanceAnchor` never runs;
  - the session stays `ready` at n, and `#catchUp` sees nothing to catch up to.
  - §6.6 step 6: "the caller wrote n+1, so it never keeps writing under teamKey_n".
- **Evidence:** reproduced by reviewer 2. `team("bob","carol")`, then `remove(["bob"])` with the listing failure armed:
  - `STORE_ERROR`, with n+1 stored;
  - the session `ready` at 2;
  - the next seal sent an item at version 2, whose item key bob's held key opens.

  With the reply dropped, the retry is `STALE_VERSION` and doesn't reload either.
- **Fix:** any failure of `#rotate` after its commit was sent forgets the session's keys and marks it for reload (`#forgetKeys`, as an internal reload does). The next write then catches up first, or fails.
  - Delta: one catch. Class: small. Product cost: none.

### C. `secureAccount` whose switch was stored, then whose adoption read failed too, leaves no team re-keyed and no trace after a re-unlock

- **Kind:** overclaim, missing duty. **Severity:** medium.
- **Actors:** a lost response and a failed read, or A2 on purpose, with whoever copied member keys before (A7, A9): the remedy's premise.
- **Disposition:** correct the text. The fix of review 073 B covers one lost response; a server failing both on purpose is A2 withholding.
- **Where:** `src/account/rotation.ts:110-116`, 125-140; `vault.ts:509-511`.
  - A retry in the same vault is `RECOVERY_NOT_SET_UP`.
  - After lock and unlock, `warnings()` is empty, and the member keys are still the ones copied.
- **Evidence:** reproduced by reviewer 1.
- **Text:** the integration guide and `using.md` replace "if it throws after rotating, unlock again and retry each team with `rekey`" with: "if `secureAccount` throws, lock, unlock again and run it again". A second run rotates once more and re-keys every team, whatever the first did.

### D. An unlock that ends during `rotate` or `secureAccount` leaves the vault on the retired version

- **Kind:** spec → code (availability). **Severity:** low.
- **Actors:** the integration's own concurrency. Only with a server that breaks rule 5, plus A7, could new keys be wrapped under the retired key: accepted, since it needs a server outside the contract.
- **Disposition:** fix (small, availability).
- **Where:** `#open` installs the version its unlock read (`vault.ts:810-815`); `#replace` adopts the rotation's version only when the vault still holds the very account it started from (`vault.ts:219-224`).
- **Evidence:** reproduced by reviewer 1:
  - the report says `rekeyed: [team-1]`;
  - the vault stays unlocked at v1, every team `not-joined`, and `rekey` gives `RECOVERY_NOT_SET_UP`.
- **Fix:** `#replace` adopts the rotation's version when the vault, still unlocked, holds an older version than it.

### E. Smaller fixes and text

**Kind:** availability, hardening, stale text. **Severity:** low.

1. **A `changePin` or `confirmRecoveryPhrase` stored but reported failed.**
   - The retry with the old credential is `WRONG_CREDENTIAL`, because the new one is already in place (reproduced for the phrase).
   - **Text:** `using.md`: after `STORE_ERROR` from either, try the new credential first.
2. **A session garbles the recovery wrap while keeping it parseable.**
   - `warnings()` then advises `secureAccount` (`recovery-key-mismatch`, `vault.ts:616`), which is `WRONG_CREDENTIAL` with the real phrase (D-56 accepts the refusal).
   - **Text:** `using.md`: set up recovery again with the PIN, or ask support.
3. **After `leaveTeam`, a receiving context sharing local storage stays `ready` and writes** (reproduced; the honest server accepts at the current version).
   - **Text:** §5.9 and `using.md`: close the team's sessions and receivers after `leaveTeam`; they keep writing until then, and until an owner rotates.
4. **A reload during `#teamKey` makes a valid item `DECRYPTION_FAILED`.**
   - Reproduced: 3 of 120.
   - **Fix:** `#teamKey` reloads once and looks again before failing. Availability.
5. **Member keys outlive `close()`.**
   - `#bundles` keeps the secret keys (`session.ts:343-351`), and a receiver's and an export's opened bundles are never wiped on success (`receiver.ts:47-91`, `member-custody.ts:248-271`).
   - **Fix:** `close()` wipes the bundles, and export and receiver wipe their copies. Hardening.
6. **A receiving context started with no anchor reports nothing**, though the vault verified the changes it skips (`member-custody.ts:256-268`, `load.ts:26`). D-57 accepts it; **accept**.

## Stop rule

The rule counts findings the [action rule](../guides/direction.md#the-action-rule) says to fix, beyond availability.

**By the action rule's letter, nothing here is required.** A and B are two-actor attacks, and the rule's default for those is to accept and document, fixing only with a small change (which both have).

**By this ledger's practice, A and B reset the count.** Earlier reviews counted small fixes of combined attacks, and above all of acceptances resting on a wrong premise: 059-C, 061-A, 063-A, 065-A.

Under that practice: no freeze candidate; clean since 073: 074, 075, and this review resets it.

The user decides which reading applies. Either way, A, B, D and E's fixes and C's text are done before the first release.

**The user's decision (2026-11-28): the letter.** A and B don't reset the count, and the stop rule now says so (ledger, `protocol-review` skill). **Freeze candidate since reviews 075 (`change`) and 076 (`adversarial`).** A, B, D and E's fixes and C's text are still done before the first release.
