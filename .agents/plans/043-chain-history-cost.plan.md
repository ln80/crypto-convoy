# Plan 043: the cost of the team's chain history

Status: draft (2026-11-28), revised after [review 079](../reviews/079-design-chain-history-cost.md) (`design`, fresh-context reviewer); awaiting approval of the revision.

## Context

A benchmark (2026-11-28; in-memory store, throwaway test) measured bytes fetched per operation:
- A version record is about 0.34 KiB per member (4 KiB for 10 members, 17 KiB for 50), and every access change adds one (D-37). The whole chain is versions × that: 1.9 MB at 10 members × 500 versions, 8.3 MB at 50 × 500.
- **Operations that fetch the whole chain:**
  - an owner's first overview in a session, and again after every rotation;
  - opening a team while the floor lags;
  - opening an old item from a fresh session.

  At 50 × 500 each is 8.3 MB and about 1 s in memory, before any network.
- **Bounded operations:** opening at the floor (9 to 38 KiB), a rotation (16 to 75 KiB, but one store call per recipient: 53 calls for 50 members), `reconcile` with nothing to do (21 KiB), a seal, `warnings()`.
- **Causes:**
  1. `#heldVersions` and the overview's held-before check read every roster down to version 1 (reviews 057 A, 061 B);
  2. a reload drops the older records the session had;
  3. the `team-key-version` query has no upper bound, so reaching back re-downloads what is loaded;
  4. a version's hash covers its whole record, so walking the key chain back needs every full record in between.

**The user decided (2026-11-28): library fixes and documented v1 limits.** The record format stays (cause 4 is a v2 project, with key transparency). This plan removes the repeated fetches; a device's first read of a team's history stays proportional to it.

## Review 079's changes

- **`toVersion` (079-A):** the shipped testing store treats an unknown query field as an equality filter, so `toVersion` would have made every session `unverified`. It is now inclusive, honoured by the kit, and stated in the guide, and the library filters both ends.
- **The rotation's listing (079-B):** sharing it with the overview would void D-55 and D-64's freshness check. It is fetched inside `#rotate`.
- **The stale floor (079-D):** a session reloads for its whole life from the floor it was opened with. It now takes the one `maintainBundles` wrote.
- **The device cache (079-C, E):** it brings most of the cost (a port, quota coupling, rosters at rest, eviction that defeats the main case) for the least gain. It is deferred to after the freeze, and the first walk per session is stated in the v1 limits instead.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| A session keeps the older records it verified across reloads, when the new chain starts on a record it holds | Free | None in the protocol; session memory | None |
| `team-key-version` queries take an inclusive `toVersion`; the library filters both ends of every answer | Small | One optional port field (§11, `RecordStore`) | Integrators: honour it, or return more; never fewer (guide, package test) |
| A rotation reads the team's `member-keys` once, inside `#rotate` after the catch-up; `#heldVersions` once per rotation | Free | One `list` instead of one per recipient | None |
| A vault-context session takes the floor `maintainBundles` wrote (or the tip it verified) | Small | The session's floor follows the vault's write (§5.8) | None |
| v1 limits documented: one history walk per session, its size | Free | — | Integrators: sizing guidance |

- **Users:** no new failure.
- **Reach:** none.
- **API:** additive. The optional query field lands before the first release.

## Design

1. **Older records across reloads** (`src/team/session.ts` `#verify`): after `verifyChain`, when the hash at the new chain's first version equals the session's chain at that version, `extendChain` with the session's older records. Otherwise nothing is kept: an assertion, since within a session the roots only rise. Kept records never go through `verifyChain`.
2. **`toVersion`** (`src/ports.ts` `RecordQuery`, `src/team/load.ts`, `src/testing/memory-record-store.ts`, §11, the integration guide):
   - inclusive;
   - `chainFrom` asks for `fromVersion: v, toVersion: first - 1`;
   - the library keeps only versions in `[fromVersion, toVersion]` from any answer, then checks they are consecutive and link, as today;
   - the guide's query table states both bounds and "a store may return more, never fewer";
   - the package test runs a store written from the guide.
3. **One listing per rotation** (`src/team/owner.ts`):
   - `#rotate` lists the team's `member-keys` once, after `core.catchUp`, and `#recipients` and `#reviewedKeys` pick from it;
   - the per-record checks and the handle pinning (D-55) are unchanged;
   - the overview's listing is never reused;
   - `#heldVersions` is computed once per rotation;
   - a duplicate for any account now fails the rotation (`key_mismatch`), as the overview does today. Only A2 can make one; `using.md` says so.
4. **The session's floor** (`src/account/member-custody.ts` `openSession`, `src/team/session.ts`):
   - the bundles handed to the session carry the floor `maintainBundles` wrote, or the tip it verified when that write was refused (as `exportBundles` does for transfers, review 055 A);
   - every reload of that session then starts there;
   - §5.8 says so.
5. **v1 limits** (`docs/scope.md`, the integration guide, `using.md`):
   - a version record is about 0.34 KiB per member;
   - each device session reads the team's history once, for an owner's first overview or an old item: about 0.34 KiB × members × versions (1.7 MB at 50 × 100, 8.3 MB at 50 × 500), and keeps it in memory;
   - the envelope for v1 is members × versions up to about 20,000;
   - after that, the bounded operations stay below 100 KiB per call;
   - `warnings()` belongs on vault open.

## Steps

One commit each.

1. **Spec and docs:** §5.8, §6.2, §11, §12, `scope.md`, the integration guide, `using.md`. Then `npm run check:spec`.
2. Records kept across reloads, and the session's floor (1, 4).
3. `toVersion` and the kit; the one listing per rotation (2, 3).
4. A benchmark kept in `test/bench/` (opt-in, `npm run bench`): bytes per operation, guarding these regressions.

## Tests

- **Step 2:**
  - after a rotation, the next overview fetches only versions above the session's chain;
  - a session opened while the floor lagged reloads from the new floor;
  - a reload onto a fork is `chain_conflict`, as today, with nothing kept.
- **Step 3:**
  - `chainFrom` sends `toVersion`;
  - a store returning more (above, below, duplicates) yields the same chain;
  - one returning fewer is `rollback`;
  - a rotation makes one `member-keys` listing, after its catch-up;
  - keys published between the review and the approval are still refused (D-55);
  - every approval test passes.
- **Step 4:** the bench runs with `npm run bench`, not in `npm test`.
- **Mutations:**
  1. the hash equality before keeping records;
  2. the both-ends filter;
  3. the listing fetched after the catch-up (moved before it, the D-55 test fails);
  4. the session's new floor.

## Reviews

- **Design review:** [079](../reviews/079-design-chain-history-cost.md), with a fresh-context reviewer. The revision follows its design.
- **Change review:** review 080, after execution.
- **Freeze count:** this plan answers no finding and adds no rule of trust; review 079 found nothing in the protocol. It doesn't reset the count.
- **After the freeze:** a device cache of pinned records (review 079 E's conditions), or a bounded `#heldVersions` walk (a 061 B decision), or the record format split (v2).

## Execution notes

(none yet)
