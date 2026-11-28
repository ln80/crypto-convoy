# Plan 042: review 076's fixes

Status: draft (2026-11-28), awaiting approval.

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

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 076-A: after a seal that failed with `STORE_ERROR`, the draft takes no new part or reference, and seals again only under the same id | Small | One state, two checks (§7.1 step 4) | Integrators: a retry under another id needs a new draft (parts uploaded again) |
| 076-B: a rotation that fails after its commit was sent marks the session stale: its keys are forgotten, and the next call reloads first | Small | One flag, one catch (§6.6 step 6) | None |
| 076-D: a rotation's version replaces an older version a concurrent unlock installed | Small (availability) | One comparison in `#replace` | None |
| 076-E4: `#teamKey` looks again once after a concurrent reload | Small (availability) | One retry, no evaluation | None |
| 076-E5: `close()` wipes the bundles' secret keys; an export and a receiver wipe their copies | Small (hardening) | — | None |
| 076-C, E1, E2, E3: text | Free | — | Integrators: three sentences in `using.md` and the integration guide |

- **Users:** no new failure, besides the draft refusing another id after a failed seal.
- **Reach:** none.
- **API:** not breaking. The draft's new refusal is a plain `Error`, like a sealed or discarded draft's.

## Design

- **076-A** (`src/content/draft.ts`, §7.1 step 4):
  - A seal that fails with `STORE_ERROR`, the one outcome where the record may be stored, sets `#failedId` to the id it tried.
  - From then on, `#next` (parts, streams) and `partRef` throw "the draft's seal failed: seal it again under the same id, or discard it".
  - `seal` under another id throws the same error.
  - `seal` under the same id goes ahead. If the first try was stored, the retry is `STALE_VERSION` (the id is taken by it): no new content under its key either way.
  - Other failures (`STALE_VERSION` after the draft's own retry, `NOT_GRANTED`, `MALFORMED_RECORD`, a closed session) leave the draft as today: nothing was stored.
  - A submission draft seals locally and closes, so it is unchanged.
  - `using.md`'s review 065 D paragraph is replaced: open the first id, retry under it, or `discard()` and start a new draft.
- **076-B** (`src/team/owner.ts` `#rotate`, `src/team/session.ts`, §6.6 step 6):
  - If `commitTeam` throws anything but `STALE_VERSION` (a refusal: nothing stored), or `core.reload()` throws, `#rotate` calls `core.markStale()` before rethrowing.
  - `markStale` forgets the team keys (`#forgetKeys`) and sets `#stale`.
  - `#catchUp` reloads when `#stale` is set, as when the local anchor is ahead, and clears it after a load that ends `ready` or `unverified`.
  - The next write or rotation then stands on n+1, catches up and refuses (`STALE_VERSION` in `#rotate`, as today), or fails: it never seals under teamKey_n while the session is stale.
  - §6.6 step 6 adds the case.
- **076-D** (`src/account/vault.ts` `#replace`): when the vault doesn't hold the account the rotation started from, but holds an older version of this account (an unlock that read the version before the switch), it takes the rotation's version and wipes the older one unless a call holds it.
  - A locked vault stays locked (review 069 A).
  - A newer version (another device rotated after) is kept.
- **076-E4** (`session.ts` `#teamKey`): when the key is missing after the await, and the session's own access changed meanwhile (a reload), look once more from the new access before `DECRYPTION_FAILED`. After `close()` it is still `DECRYPTION_FAILED`, as `using.md` says.
- **076-E5:**
  - `TeamSession.close()` wipes `#bundles`' signing and encryption secret keys, after the team keys, and the doc comment says so;
  - `exportBundles` wipes the bundles it opened, once sealed;
  - the receiver wipes the transfer's seeds once its key pairs are built.

  Each copy is the call's own; execution checks that no other holder shares the buffers.
- **Text:**
  - **076-C:** the integration guide's and `using.md`'s "if it throws after rotating, unlock again and retry each team with `rekey`" becomes "if `secureAccount` throws, lock, unlock again and run it again: a second run rotates once more and re-keys every team".
  - **076-E1:** `using.md`: after `STORE_ERROR` from `changePin` or `confirmRecoveryPhrase`, try the new credential first; it may be in place.
  - **076-E2:** `using.md`, `recovery-key-mismatch`: if `secureAccount` with the real phrase is `WRONG_CREDENTIAL`, set up recovery again with the PIN (`beginRecoverySetup`, `confirmRecoveryPhrase(…, { currentPin })`), or ask support.
  - **076-E3:** §5.9 and `using.md`: sessions and receivers opened before `leaveTeam` keep working until closed, and until an owner rotates the account out: close them.

## Steps

One commit each.

1. **Text and spec:** §5.9, §6.6 step 6, §7.1 step 4, `using.md`, the integration guide. Then `npm run check:spec`.
2. **076-A.**
3. **076-B.**
4. **076-D, E4, E5.**

## Tests

- **076-A**, review 076's case in `test/security/`:
  1. a stored seal whose reply is lost; `openItem` served null;
  2. `remove(["bob"])`;
  3. the draft refuses a new part and another id; the same id gives `STALE_VERSION`;
  4. bob's key opens nothing new.

  A refused seal (`STALE_VERSION`) still lets the draft seal under another id.
- **076-B**, both triggers, reproduced:
  - a reload listing failure after the commit;
  - a dropped reply.

  After `STORE_ERROR`, the next seal is at n+1, or fails; never at n. A refused rotation (`STALE_VERSION` from the store) doesn't mark the session stale.
- **076-D:** an unlock ending during `secureAccount` leaves the vault at the new version, with its teams `ready`; a lock meanwhile still leaves it locked.
- **076-E4:** review 076's reload race, 120 trials: no `DECRYPTION_FAILED` for a valid item.
- **076-E5:** after `close()`, the session's bundle secrets are zeros; an export's and a receiver's opened copies are wiped (spied `wipe`).
- **Mutations, each restored, each caught:**
  1. the draft's id check;
  2. the draft's part check;
  3. `markStale` in `#rotate`;
  4. `#replace`'s version comparison;
  5. `#teamKey`'s second look.

## Reviews

- **Design review:** the workflow asks for one, because §6.6 step 6 and §7.1 step 4 change. The changes are small and add no input, so I propose review 077 (`design`) run in this session, without a fresh-context reviewer. The skill makes the fresh reviewer mandatory for `design`, so that is the user's call.
- **Change review:** review 078, after execution.
- **Then:** the formal models checked against the protocol changed since plan 027, the cheaper pre-audit steps, and the external audit.

## Execution notes

(none yet)
