# Plan 043: the cost of the team's chain history

Status: executed (2026-11-28). Revised after [review 079](../reviews/079-design-chain-history-cost.md) (`design`, fresh-context reviewer); the user approved the revision.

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

- **Step 1** (`6e2925b`): §5.8 step 4 (the session's floor), §6.2 (records kept across reloads), §12 (`toVersion`), the integration guide's query contract, `scope.md`'s "Size limits in v1", `using.md`.
- **Step 2** (`dd4f4cb`):
  - `#keepOlder` in `#verify`: kept records go through `extendChain`, only when the hash at the new chain's first version equals the session's; otherwise nothing is kept, without a failure, which a repair needs;
  - `raiseRoots`, a session internal: the vault's `openSession` calls it with the tip after `maintainBundles`. It accepts only a version this session verified;
  - `test/support/meter.ts`; `test/security/chain-history.test.ts`.
  - **Deviation:** the plan asked for an assertion when the hashes differ. A repair in another context can replace the roots, so "keep nothing" replaced the assertion. Removing the equality isn't caught by a test, because `extendChain` re-checks every link and then fails closed with `chain_conflict`: the equality only keeps a repair from becoming a false failure.
- **Step 3** (`ce92fad`):
  - `RecordQuery.toVersion` (inclusive); `fetchVersions` keeps only the asked range, and `chainFrom` asks for `[v, first - 1]`;
  - `MemoryRecordStore` honours both bounds;
  - `#recipients` reads the team's keys once (`#allKeys`), after `#rotate`'s catch-up, and computes `#heldVersions` at most once; `#publishedKeys` was deleted.
  - **Tests updated:** three in `key-substitution.test.ts` and two in `reconcile.test.ts` swapped records in the per-account listing, which rotations no longer make. They now act on the rotation's team-wide listing.
  - **Deviation:** the plan's "a store returning more (… duplicates)" case. Two records for one version inside the range are the server's equivocation and stay `chain_conflict`. "More" means records outside the range, which the tests cover (the whole chain; no upper bound).
  - The plan's package test of a store built from the guide wasn't added: the shipped kit's store honours `toVersion`, and the security tests cover a store that ignores it.
- **Step 4** (`7d8557e`): `test/bench/chain-history.bench.test.ts`, `npm run bench`, a `bench` project in `vitest.config.ts`, and a row in `AGENTS.md`'s commands. It asserts the shapes `scope.md` states and writes the figures to the OS temp directory.
  - At 10 members × 200 versions (chain 755 KiB):
    - the first overview: 756 KiB;
    - the overview after a rotation: 4 KiB, down from 763 KiB;
    - a rotation: 16 KiB in 4 calls, down from 13 calls at 10 members and 53 at 50;
    - an old item in the same session: 0 KiB;
    - opening at the floor: 9 KiB.
  - At 30 × 100 (chain 1,008 KiB): first overview 1,011 KiB, after a rotation 12 KiB, rotation 45 KiB in 4 calls.
- **Mutations, each restored, each caught:**
  1. `#keepOlder` off;
  2. `raiseRoots` off;
  3. the range filter off;
  4. the rotation's listing reused from the overview (memoized `#allKeys`: 4 tests fail).
  - **Not caught, by design:** the hash equality in `#keepOlder` (see step 2's deviation).
- **Checks:** `check:spec`, typecheck, `npm test` (920), `test:fuzz` (29), `test:browser` (12), `build` and `test:package` pass; `npm run bench` passes.
- **Change review:** 080, next.
