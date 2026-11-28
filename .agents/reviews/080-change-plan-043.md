# Review 080: change, after plan 043 (the cost of the team's chain history)

Mode: `change`, in this session. Scope: plan 043 at `57c8c77` (`6e2925b` to `57c8c77`), against `40abcba`.
- **Docs:** §5.8 step 4, §6.2, §12's `list`, the integration guide's query contract, `scope.md`'s "Size limits in v1", `using.md`, `AGENTS.md`'s commands.
- **Code:**
  - `src/team/session.ts` (`#keepOlder`, `raiseRoots`), `src/account/member-custody.ts` (`openSession`);
  - `src/team/load.ts` (`fetchVersions`, `chainFrom`), `src/ports.ts` (`toVersion`), `src/testing/memory-record-store.ts`;
  - `src/team/owner.ts` (`#recipients`, `#reviewedKeys`).

Read only.

## Checked

- **Baseline:** `check:spec` passes. Plan 043's notes report `npm test` (920), fuzz, browser, build, package and `npm run bench` passing.
- **Spec → code:**
  - **§5.8 step 4:** `openSession` raises the session's roots to the tip after `recordVaultAnchor` and `maintainBundles`. That tip is what `maintainBundles` writes as the floor, and what a transfer carries when that write is refused (review 055 A). `raiseRoots` accepts only a version and hash the session verified, so every earlier root lies below it, pinned. Reloads then start at the tip; roots only rose.
  - **§6.2:** `#keepOlder` adds older records only through `extendChain`, which re-checks every link, and only when the reloaded chain's first record has the hash the session holds. Kept records never reach `verifyChain`, so none is a root. The owner rule, rosters and reports get what a fetch would return (review 079 found sound).
  - **§12:** `fetchVersions` keeps only the asked range, both ends. An answer with fewer records is `rollback`; two records for one version stay `chain_conflict`.
  - **D-55, D-64:** `#recipients` lists the team's keys once, inside `#rotate` after its catch-up. The approval and recipient checks are unchanged. The mutation that reuses the overview's listing fails four tests (plan 043's notes).
- **Ripple:**
  - the integration guide states the query contract;
  - `using.md` names the duplicate case and the session reuse;
  - `AGENTS.md` lists `npm run bench`;
  - `scope.md`'s figures match the bench (finding A).
- **Not checked:** the learning course; doconvoy (047-A); memory use beyond the stated "kept for the session".

## Findings

### A. `scope.md`'s size limits omit what opening a team reads

- **Kind:** stale text (incomplete). **Severity:** low. **Disposition:** correct the text.
- **Where:** `docs/scope.md`, "Size limits in v1". Opening a team verifies the chain from the account's floor (§6.1), so it reads every version added since the account last opened it through the vault: proportional to that gap, not to the roster alone. The bench's "opening at the floor" (9 to 23 KiB) is the case with no gap. The limits list only the first overview and old items as history reads.
- **Fix:** one bullet: opening a team reads the versions added since the account's last vault open of it (the floor), about 0.34 KiB × members per version, then the vault raises the floor (§5.8).

## Edit-only

A's text: do it now. It doesn't count toward the freeze.

## Stop rule

Nothing the action rule says to fix. The protocol stays a freeze candidate (reviews 075 and 076). Next: A, then the formal models checked against the protocol changed since plan 027.
