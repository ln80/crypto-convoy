# Plan 043: the cost of the team's chain history

Status: draft (2026-11-28), awaiting approval.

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

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| A session keeps the older records it verified across reloads | Free | None in the protocol; session memory | None |
| `team-key-version` queries take an optional `toVersion`; the library filters whatever comes back | Small | One optional port field (§11, `RecordStore`) | Integrators: a server may honour it, to send less; one that ignores it stays correct |
| A rotation reads its recipients' keys in one listing | Free | One `list` instead of one call per recipient | None |
| An optional `RecordCache` port keeps verified older records on the device; each is re-checked by hash on use, and a mismatch is a cache miss | Small | One optional port, two methods; local state that is never a root of trust | Integrators: optional; the browser adapter provides one on IndexedDB |
| v1 size envelope and per-operation costs documented | Free | — | Integrators: sizing guidance |

- **Users:** no new failure.
- **Reach:** devices without the cache behave as today, minus the repeated fetches.
- **API:** additive only. An optional query field and an optional port, so not breaking. Both land before the first release, when the ports freeze.

## Design

1. **Keep older records across reloads** (`src/team/session.ts` `#verify`):
   - when a reload's chain starts above the records the session already held, the session extends the new chain with them through `extendChain`, which checks every hash link down from the new chain's lowest record;
   - a record that doesn't link is dropped, and fetched again when needed;
   - nothing older becomes a root, so the roots stay those of §6.1.
2. **`toVersion`** (`src/ports.ts` `RecordQuery`, `src/team/load.ts`, §11, the integration guide):
   - `chainFrom` asks for `fromVersion: v, toVersion: first - 1`;
   - the library still filters to that range and checks that the versions are consecutive, as today;
   - `MemoryRecordStore` honours it, and the integration guide shows a server indexing by version.
3. **One listing per rotation** (`src/team/owner.ts` `#recipients`, `#reviewedKeys`): the team's `member-keys` records are read once per rotation, the `#allKeys` listing, and each recipient's record is picked from it. The checks per record are unchanged. Approvals are still pinned to the handle's keys hash (D-55).
4. **`RecordCache`** (`src/ports.ts`, `src/team/load.ts`, `src/browser/`, `src/testing/`, §3.7, §6.2):
   - `getTeamKeyVersions(teamId, fromVersion, toVersion) → unknown[]` and `putTeamKeyVersions(teamId, records)`;
   - before asking the server for records below the chain, `chainFrom` takes what the cache holds, and fetches only the versions missing;
   - every cached record is parsed and checked by hash link exactly as a fetched one (§6.2). One that fails is dropped from the cache and fetched again, never a `TRUST_FAILURE`, so a planted entry (A7, A9) costs a fetch;
   - only records below the verified chain's lowest root are stored: records already pinned by hash, never a tip, a root or an anchor;
   - optional: without it, step 1 still removes the repeats within a session;
   - the browser adapter stores records on IndexedDB, encrypted like the other values (§3.7), with a size cap per team that evicts the oldest; `MemoryRecordStore`'s companion goes in `crypto-convoy/testing`.
5. **v1 limits** (`docs/scope.md`, the integration guide, `using.md`):
   - the size of a version record;
   - which operations read the whole history on a device's first read, and the benchmark's figures;
   - an envelope for v1: up to about 100 members and 1,000 versions per team, with the cache;
   - `warnings()` on vault open, not per render.

## Steps

One commit each.

1. **Spec and docs:** §3.7, §6.2, §11, §12 (the ports), `scope.md`, the integration guide, `using.md`. Then `npm run check:spec`.
2. Keeping records across reloads.
3. `toVersion`, and the one listing per rotation.
4. `RecordCache`: the port, the library's use, the memory and IndexedDB adapters.
5. A benchmark kept in `test/bench/` (opt-in, like `test:fuzz`): bytes per operation for a few sizes. It guards the regressions this plan removes.

## Tests

- **Step 2:** after a rotation, the next overview fetches only the versions above the session's chain (the meter from the benchmark). An older record the server serves changed is never kept: `chain_conflict` as today.
- **Step 3:**
  - `chainFrom` asks with `toVersion`, and a store that ignores it still yields the same chain;
  - a rotation makes one `member-keys` listing;
  - every approval test still passes.
- **Step 4:**
  - a second session fetches no older record the cache holds;
  - a planted, garbled or swapped cache entry is a miss and a fetch, never a trust failure, and the session reads the true record;
  - the cache never holds a record at or above a root;
  - the browser adapter passes the same suite (fake IndexedDB).
- **Step 5:** the bench runs with `npm run bench`, not in `npm test`.
- **Mutations:**
  1. the hash check of cached records;
  2. the "below the lowest root" rule for writing to the cache;
  3. the filter of `toVersion` results.

## Reviews

- **Design review:** the workflow asks for one. The cache is a new input written by A7 and A9, and `toVersion` changes a port. Review 079, `design`, with a fresh-context reviewer, per the skill.
- **Change review:** review 080, after execution.
- **Freeze count:** this plan answers no finding and adds no rule of trust. I propose it doesn't reset the count, as after plan 040. The design review decides whether the cache is an input someone can forge to more than availability.

## Execution notes

(none yet)
