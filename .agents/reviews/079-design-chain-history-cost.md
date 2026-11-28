# Review 079: design, plan 043 (the cost of the team's chain history)

Mode: `design`, with one fresh-context reviewer. Scope: [plan 043](../plans/043-chain-history-cost.plan.md) as drafted (`495d4b6`), against `docs/`, `src/` and `test/` at `61332c9`. Read only; no spec or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (913).
- **Fresh-context reviewer:** given the proposal, `docs/`, `src/` and `test/` only. It ran two probes against today's code (`zz-079-*`, deleted).
- **This session:** the cache against the chain's hash links: a cached record is used only if it links to a pinned one, as a fetched one is.
- **What the proposal adds:**
  - records kept across reloads (memory);
  - an optional query field;
  - one listing per rotation;
  - an optional device cache with its own failure rule;
  - documented limits.
- **Found sound:**
  - **No part accepts a record that a hash link doesn't pin**, provided the rules in the findings are written down.
  - **After a reload onto a fork or a rollback**, the anchor check fails first and nothing is kept. After a successful reload, kept records are what a fetch would return, so the owner rule, `#heldVersions`, `outdated` and `openOwnAccess` get today's input.
  - **`toVersion` answers:** fewer records are `rollback`, more above are filtered out, below or duplicated are `rollback` or `chain_conflict`. Nothing new is accepted.
  - **One team-wide listing per rotation** gives the server fewer choices than one per recipient. Every pick is pinned by `keysHash`.
- **Not checked:** the vault and receiver paths beyond `loadChain`; `membership.ts` in detail; the formal models; the CPU cost of re-parsing.

## Findings

All findings are about the proposal; no attack on the current code.

### A. The testing kit's store answers nothing to a query with `toVersion`

- **Kind:** spec → code (the plan). **Severity:** high for the plan: an honest but literal store makes every session `unverified`. **Disposition:** change the design.
- **Where:** `MemoryRecordStore.#list` treats any unknown query field as an equality filter (`src/testing/memory-record-store.ts:137`), and an empty answer is `TRUST_FAILURE` (`rollback`, `src/team/load.ts:54`). Any integration mapping query fields to an equality `WHERE` does the same. So "a server that ignores it stays correct" isn't true of the stores we ship or describe.
- **Evidence:** reproduced by the reviewer: 2 records without `toVersion`, 0 with it.
- **Design change:**
  - `toVersion` is inclusive;
  - the kit and `memory-record-store.ts` honour it;
  - the integration guide states the query's contract (both bounds inclusive; a store may return more, never fewer);
  - the package test checks a store built from the guide;
  - the library filters both ends of every answer. Today a record below `fromVersion` is `rollback` (probe P3); the filter keeps that only for a gap.

### B. Sharing the overview's listing with a rotation would void the freshness check

- **Kind:** forgeable input (the plan). **Severity:** high for the plan. **Disposition:** change the design.
- **Where:** `#reviewedKeys` checks that no keys were published since the plan or review (D-55, D-64, `src/team/owner.ts:245-247`). If the rotation's single listing came from the overview (`#snapshot`), that check would always pass, and keys the user retired (TH-37) would be approved.
- **Evidence:** read from the code.
- **Design change:** the listing is fetched inside `#rotate`, after `catchUp`, and never carried over from an overview. `#heldVersions` is computed once per rotation: today it runs again for each approval (`owner.ts:251`).

### C. Cache entries through the usual parser make a planted entry a trust failure

- **Kind:** forgeable input (the plan). **Severity:** medium (A7 or A9 alone, availability). **Disposition:** moot if the cache is deferred (E).
- **Where:** `parseTeamKeyVersion` throws `TRUST_FAILURE` for another team's record (`src/records/team-key-version.ts:180-181`). A cache read through `fetchVersions` would turn a planted entry into `unverified`.
- **Also:**
  - answers merged without a range filter and a single source per version give `chain_conflict` from an honest server (`load.ts:53`, `chain.ts:143`);
  - a cache entry must be wire JSON with its hash recomputed;
  - the read side must enforce "below the lowest root", not only the write side.

### D. A session reloads from the floor it was opened with, for its whole life

- **Kind:** missing case (the plan). **Severity:** medium (cost).
- **Disposition:** change the design (add a step).
- **Where:**
  - `openSession` opens the session with the bundles' floor from before `maintainBundles` moves it (`src/account/member-custody.ts:227-232`), and the session's bundles are fixed (`session.ts:71-73`);
  - so every reload and catch-up of a vault-context session starts at the old floor, which is the whole chain when the floor lagged. This is the benchmark's "opening while the floor lags", repeated at every reload.
- **Evidence:** reproduced by the reviewer (probe P2b: after `rotate`, the reload fetched from version 1).
- **Design change:** the session opened by `openSession` takes, as its floor, the one `maintainBundles` wrote, or the tip it verified when that write fails, as the next open would. That floor was moved along this very chain by the vault, so it is no new kind of root.

### E. The device cache brings most of the cost for the least gain

- **Kind:** hardening with a cost (the plan). **Severity:** medium.
- **Disposition:** defer the cache to after the freeze.
- **Where and why:**
  - **The gain left:** with A, B, D and keeping records across reloads, the cache only saves a fresh session's first walk below its floor.
  - **New state:** a port, eviction, caps per team and in total, and a failure rule opposite to §3.7's ("a value that fails to decrypt is an error"), in the same adapter.
  - **Storage quota:**
    - about 33 MB at the proposal's envelope;
    - a cache write competing with `setAnchor` makes reloads fail (`STORE_ERROR`);
    - a browser evicting the origin takes the device key and anchors with it.
  - **At rest:** a device copy (A7) keeps the team's rosters and owner history readable after revocation or `leaveTeam`; until now it kept hashes only (TH-10).
  - **Eviction:** removing the oldest records defeats `#heldVersions`' walk to version 1, the main case.
  - **Detection:** a warm cache hides a server forking or withholding records below the floor. They are pinned anyway, but it is a lost signal.
- **Instead:**
  - the remaining first-walk cost is stated in the v1 limits;
  - the cache, or a bounded `#heldVersions` walk (a weakening of 061 B that needs its own decision), are post-freeze options.

### F. Smaller points

1. **Keeping records across reloads:** the "a record that doesn't link is dropped" branch can't fire. Within a session the floor and the vault anchor are fixed, and the local anchor only advances, so the new chain's first record is one the old chain held. Make it an assertion: kept records are added only when the hash at the new chain's first version equals the session's, never fed to `verifyChain`.
2. **Memory:** up to the whole history stays in memory per session (8.3 MB at 50 × 500); the limits say so.
3. **`#ascending` on every account's records,** with one team-wide listing, fails a rotation on a duplicate for an unrelated account. Only A2 can make one, and the overview behaves so today: a behaviour change, documented.
4. **`chainFrom` parses and verifies every record above `first`** that an unbounded answer returns; `toVersion` ends that too.

## Revised design (for plan 043)

1. **Keep older records across reloads** (F1's rule).
2. **`toVersion`,** inclusive and honoured by the kit; the library filters both ends; the guide states the contract; a package test (A).
3. **One listing per rotation,** fetched inside `#rotate` after `catchUp`; `#heldVersions` once per rotation (B).
4. **The vault-context session takes the floor `maintainBundles` wrote** (D).
5. **No device cache in v1** (E). The limits state each device session's first walk.
6. **v1 limits.** Per session, an owner's first overview, and an old item opened from a fresh session, read the history once: about 0.34 KiB × members × versions.
   - For example: 1.7 MB at 50 × 100, 3.4 MB at 100 × 100, 8.3 MB at 50 × 500.
   - Proposed envelope: members × versions up to about 20,000 (7 MB per session's first walk).
   - `warnings()` on vault open.

Delta: one optional query field, a floor handed to the session, and one listing moved. No new local state. Class: small.

## Stop rule

No finding the action rule says to fix in the protocol: every finding concerns the proposal. The protocol stays a freeze candidate (reviews 075 and 076).
