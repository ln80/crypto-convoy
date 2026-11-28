# Review 078: change, after plan 042 (review 076's fixes)

Mode: `change`, in this session. Scope: plan 042 at `5b448ab` (`caf5343` to `5b448ab`), against `b64d181`.
- **Docs:** §5.9, §6.6 step 6, §7.1 step 4, SP-07's Limit, `using.md`, the integration guide, `retired-terms.json`.
- **Code:**
  - `src/content/draft.ts` and the item and submission seal callbacks;
  - `src/team/session.ts` (`#writeFloor`, `#catchUp`, `#requireFloor`, `#teamKey`, `#chainFrom`) and `src/team/owner.ts` (`#rotate`, `createInvite`);
  - `src/account/vault.ts` (`#open`, `#replace`), `member-custody.ts` (`exportBundles`), `src/team/receiver.ts`.

Read only, apart from one throwaway test (`zz-078-repro`), deleted.

## Checked

- **Baseline:** `check:spec` passes. Plan 042's notes report `npm test` (913), fuzz, browser, build and package passing.
- **Spec → code:**
  - **§7.1 step 4:** `sent()` runs right before the item's commit, after `checkId`, the version check and the team key. Both commits (the first try, and the retry after the version moved) bind the same id. `#next` and a seal under another id throw, `partRef` stays open, and submission drafts never bind.
  - **§6.6 step 6:**
    - the floor is set before `commitTeam` and never lowered;
    - writes (`#atCurrentVersion`, its retry), `inviteAnchor` and `createInvite` reload below it, then refuse;
    - a rotation reloads and builds from where it stands;
    - reads are untouched.
  - **The vault's rule:** `#open` reads the accepted version before the lock check, so nothing awaits between the check and the assignment (review 071 E holds). `#replace` keeps a locked vault locked and a newer version, and wipes an older held account unless a call holds it.
  - **`#teamKey`:**
    - it uses the chain its own `#chainFrom` returned;
    - a read looks again after a reload, a write fails closed;
    - `#chainFrom` keeps its extension only if no reload replaced the chain.
  - **The wipes:** each copy is the call's own. The receiver's encryption secrets, which the session's pairs alias, are untouched.
- **Ripple:**
  - `using.md` covers each new behaviour, and the retired phrases are gone from `docs/`;
  - `key-hierarchy.md`'s item key row holds again (076 A);
  - SP-07's Limit matches §6.6 step 6.
- **Callers of `#chainFrom`:** `owner.ts:201`, 280-286 and 394 use the returned chain. `#holdersOf` reads the session's chain instead (finding A).
- **Not checked:** the learning course; doconvoy (047-A).

## Findings

### A. `#holdersOf` reads the session's chain after `#chainFrom`, not the chain it returned

- **Kind:** spec → code (robustness). **Severity:** low.
- **Disposition:** fix (small); it doesn't count toward the freeze.
- **Where:** `src/team/session.ts` `#holdersOf`: `await this.#chainFrom(version); return holdersOf(this.#record(version))`.
  - Since plan 042, a reload during that await keeps its own chain, so `#record(version)` finds nothing when the reload's chain doesn't reach `version`, and `holdersOf` gets `undefined`.
  - Before plan 042, the stale extension overwrote the reload's chain instead: the bug plan 042 fixed in `#teamKey`.
- **Evidence:** unconfirmed. A throwaway race of `holdersOf(1)` against reloads after rotations found no failure: the reload's chain reached version 1. The owner code asks only for the current version (`owner.ts:210`), which every reloaded chain holds. A session rooted above `version` (an extra root, a repair) would hit it.
- **Fix:** `holdersOf` reads the record from the chain `#chainFrom` returned, as `#teamKey` does.

### B. §9's `STALE_VERSION` row omits two new cases

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text.
- **Where:** `docs/protocol.md` §9. Since plan 042, `STALE_VERSION` also answers:
  - an unlock that a rotation overtook (unlock again);
  - a write, invite or anchor below a failed rotation's floor (retry the rotation, or reload once it is served).
- **Fix:** add both to the row's meaning and retry columns.

## Edit-only

A's line and B's text: do them now. Neither counts toward the freeze.

## Stop rule

Nothing the action rule says to fix beyond availability. The protocol stays a freeze candidate (reviews 075 and 076). Next: A and B, then the formal models checked against the protocol changed since plan 027.
