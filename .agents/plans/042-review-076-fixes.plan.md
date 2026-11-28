# Plan 042: review 076's fixes

Status: executed (2026-11-28). Revised after [review 077](../reviews/077-design-review-076-fixes.md) (`design`, fresh-context reviewer); the user approved the revision.

## Context

Review 076 (`adversarial`, three fresh-context reviewers) found no one-actor attack. The user decided (2026-11-28) to read the stop rule by the action rule's letter: small fixes of two-actor findings don't reset the count. The protocol is a **freeze candidate since reviews 075 and 076**. This plan does 076's fixes and text before the first release; none of them counts toward the freeze.

- **076-A:** a draft whose seal failed takes new parts and another id. With the server hiding the first item, two items share one key, and a removed member reads what was added after the removal (A2 with A4; review 065 D's premise is wrong).
- **076-B:** a team rotation that was stored but ended in an error other than a trust failure leaves the session `ready` at n, writing under the key a removed member holds (A2 with A4; §6.6 step 6 overclaims).
- **076-C:** `secureAccount` whose switch and adoption read both failed leaves no team re-keyed and no trace (text).
- **076-D:** an unlock ending during a rotation leaves the vault on the retired version (availability).
- **076-E:**
  1. a credential retry after `STORE_ERROR`;
  2. a garbled recovery wrap's advice;
  3. sessions after `leaveTeam`;
  4. `#teamKey` and a concurrent reload;
  5. member keys kept after `close()`, an export or a transfer;
  6. accepted.

## Review 077's changes

The draft would have missed its own scenarios:
- the draft froze only on `STORE_ERROR`, and the server answers `STALE_VERSION` after storing (077-A);
- the stale flag gave nothing against the server, and broke reads (077-B);
- the second look in `#teamKey` let a write land below a verified version (077-C);
- two wipes zeroed buffers other code holds (077-D);
- `#replace` covered one ordering of two (077-E).

The revision follows review 077's design.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 076-A: a draft is bound to the id of its first seal that reached the store, whatever came back; it then takes no new part, and seals only under that id | Small | One id per draft (§7.1 step 4); deletes `using.md`'s check-before-another-id duty | Integrators: an id collision, or any failed seal, means a new draft for another id |
| 076-B: a write floor in memory: `#rotate` sets it to n+1 before sending; a write or rotation below it reloads, then refuses with `STALE_VERSION` | Small | One number per session (§6.6 step 6, SP-07 Limit) | Users: after a failed rotation, writes wait until the rotation is retried or the chain reaches n+1 |
| 076-D: the vault's account changes only to a version at or above the one it holds, never below the device's accepted one | Small (availability) | One rule in `#open` and `#replace`, replacing an identity check | An unlock that a rotation overtook: `STALE_VERSION`, unlock again |
| 076-E4: `#teamKey` looks again once after a concurrent reload, for reads only | Small (availability) | One retry on read paths | None |
| 076-E5: `exportBundles` wipes its opened bundles in `finally`; the receiver wipes the transfer's signing seeds | Small (hardening) | Two wipes | None |
| 076-C, E1, E2, E3, and `close()` keeping member keys: text | Free | — | Integrators: sentences in `using.md` and the integration guide |

- **API:** not breaking. The draft's refusal is a plain `Error`, like a sealed or discarded draft's.
- **Reach:** none.

## Design

- **076-A** (`src/content/draft.ts`, §7.1 step 4):
  - The draft's first `seal(id)` that reaches the store (past `checkId`, `NOT_GRANTED` and the closed check) sets `#boundId`, before the commit is sent.
  - After a failure with `#boundId` set:
    - `#next` (parts and streams) throws "the draft's seal failed: seal it again under the same id, or discard it";
    - `seal` under another id throws the same.
  - `seal(#boundId)` goes ahead; a stored first try makes it `STALE_VERSION`, and the integration opens the item or discards the draft.
  - `partRef` stays open: a reference adds no content under the key.
  - The draft's own retry after the team version moved (same id, same key at n+1) is unchanged.
  - Submission drafts are unchanged.
  - `using.md`'s review 065 D paragraph is replaced by this rule.
- **076-B** (`src/team/owner.ts`, `src/team/session.ts`, §6.6 step 6):
  - `#rotate` sets `core.writeFloor(written)` before `commitTeam`, whatever happens next.
  - `#atCurrentVersion` and `#rotate`'s start, when `currentVersion < floor`, reload (`#load`). If the session is still below the floor, `STALE_VERSION`, nothing sent.
  - Reads are unaffected, and no key is forgotten.
  - A session opened again starts with no floor: SP-07's Limit says so (the local anchor moves only along a verified chain).
- **076-D** (`src/account/vault.ts`):
  - `#open(account, locks)`, after `acceptVersion`: if the device's accepted version (`deviceKeys.getAccountKeyVersion`) is above `account.version`, or the vault holds a higher version, wipe and throw `STALE_VERSION`.
  - `#replace(current, next)`: if the vault is unlocked and holds a version below `next.version`, take `next` and wipe the older one unless held. `lock()` resets.
- **076-E4** (`session.ts`): `#teamKey(version, { read })`. On a read path, a key missing after the await with `#own` changed meanwhile looks once more from the new access. Writes keep `DECRYPTION_FAILED`, nothing sent.
- **076-E5:**
  - `exportBundles` wipes `signingSeed` and `encryptionSecretKey` of the bundles it opened, in `finally` (it owns them);
  - the receiver wipes the transfer's `signingSeed`s once the key pairs are built (`crypto_sign_seed_keypair` copies them), not the encryption secrets, which the session's pairs alias;
  - `close()` keeps the member keys: its doc comment and `using.md` say so (best effort, D-21);
  - a `withBundles` helper wiping every opened bundle, with `ownerSigner` handing out copies, is left for after the freeze.
- **Text:**
  - **076-C:** "if `secureAccount` throws, lock, unlock again and run it again".
  - **076-E1:** after `STORE_ERROR` from `changePin` or `confirmRecoveryPhrase`, try the new credential first.
  - **076-E2:** `recovery-key-mismatch` with `secureAccount` refused: set up recovery again with the PIN, or ask support.
  - **076-E3:** §5.9 and `using.md`: close a team's sessions and receivers after `leaveTeam`.
  - **076-D:** `using.md`: an unlock that a rotation overtook is `STALE_VERSION`; unlock again.

## Steps

One commit each.

1. **Text and spec:** §5.9, §6.6 step 6, §7.1 step 4, SP-07 Limit, `using.md`, the integration guide. Then `npm run check:spec`.
2. **076-A.**
3. **076-B.**
4. **076-D, E4, E5.**

## Tests

- **076-A:**
  - review 076's case with a lost reply;
  - review 077's case with `STALE_VERSION` after storing: the draft refuses new parts and another id, and bob's key opens nothing new;
  - a seal refused by `checkId` or `NOT_GRANTED` leaves the draft open.
- **076-B**, each trigger (a dropped reply, a reload listing failure, `StoreConflictError` after storing, a reload served up to n):
  - the next seal is refused with nothing sent below n+1;
  - once n+1 is served, writes go ahead;
  - reads work throughout.
- **076-D:** both orderings of review 076 D and review 077 E end with the vault at a + 1 or locked, never unlocked at a.
- **076-E4:** review 076's reload race, 120 trials: no `DECRYPTION_FAILED` for a valid item. A write in the same race sends nothing below the verified version.
- **076-E5:** an export's and a receiver's wipes (spied `wipe`). The key-lifetime harness still passes (`close()` during `remove` and `reconcile`).
- **Mutations, each restored, each caught:**
  1. the draft's id binding;
  2. the write floor;
  3. the vault's version rule in `#open`;
  4. the read-only restriction of the second look.

## Reviews

- **Design review:** [077](../reviews/077-design-review-076-fixes.md), with a fresh-context reviewer (the user's choice). The revision follows its design.
- **Change review:** review 078, after execution.
- **Then:** the formal models checked against the protocol changed since plan 027, the cheaper pre-audit steps, and the external audit.

## Execution notes

- **Step 1** (`caf5343`):
  - §6.6 step 6 (the write floor), §7.1 step 4 (the draft bound to its id), §5.9 (sessions open after `leaveTeam`);
  - SP-07's Limit;
  - `using.md`: the draft rule, writes after a failed rotation, `secureAccount`'s retry, credential retries, the overtaken unlock, a garbled recovery wrap, `close()` keeping member keys, `leaveTeam`;
  - the integration guide;
  - two retired phrases added to `scripts/retired-terms.json`. Their missing `allow` field crashed `check:spec`; it was added in the same, amended commit.
- **Step 2** (`3dbab4e`):
  - the seal callback gets a `sent()` hook, which the item seal calls right before its commit; the draft keeps `#boundId`;
  - `#next` and a seal under another id throw;
  - submission drafts never call `sent()`;
  - tests in `member-removal.test.ts` (a lost reply, and `STALE_VERSION` after storing), and a seal refused by `checkId` leaving the draft open.
- **Step 3** (`f23802e`):
  - `setWriteFloor` in the session internals, called by `#rotate` before `commitTeam`;
  - `#catchUp` reloads below the floor and refuses, except for a rotation (`catchUp({ rotation: true })`).
  - **Deviation:** as first written, the floor also refused the owner's retry of the failed rotation, which would have left a session stuck forever after an honest failure. Rotations are exempt, and §6.6 step 6 says so.
  - Four tests: three triggers with the server hiding n+1, then serving it, and a rotation never stored, then retried.
- **Step 4** (`cff950f`):
  - **The vault's version rule:** `#open` refuses below the device's accepted version or the held one (`STALE_VERSION`), and `#replace` adopts over an older held version.
    - **Deviation:** the first version read the accepted version after the lock check, an await that let a `lock()` through. The key-lifetime harness caught it; the read now comes first.
  - **The read-only second look in `#teamKey`.**
    - **Deviation:** the race test only reproduced once each trial followed a rotation, and then it failed with the fix in place. The root cause was a read's `#chainFrom` writing its stale extension over a reload's newer chain, leaving the session's chain below its own access (a `TypeError` in `openPreviousKey`). Now `#chainFrom` keeps its chain only if no reload replaced it, and `#teamKey` uses the chain it extended and fails closed when its starting key was forgotten.
  - **The wipes:** `exportBundles` (in `finally`), and the receiver's signing seeds.
  - **`close()`'s doc comment.**
  - **Tests:** both vault orderings (`account-rotation.test.ts`), the reload race at 60 depths (`key-lifetime.test.ts`), and the wipes (`key-transfer.test.ts`).
- **Mutations, each restored, each caught:**
  1. the draft's binding;
  2. the write floor;
  3. `#open`'s version rule;
  4. `#replace`'s rule;
  5. the chain guard in `#chainFrom`;
  6. the read retry.
  - **Not run:** the second look extended to writes (plan mutation 4). By the code, writes fail closed when their starting key was forgotten.
- **Checks:** `check:spec`, typecheck, `npm test` (913), `test:fuzz` (29), `test:browser` (12), `build` and `test:package` pass.
- **Change review:** 078, next.
