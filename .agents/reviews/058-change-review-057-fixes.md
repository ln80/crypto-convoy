# Review 058: change, after plan 033 (review 057's fixes)

Mode: `change`, in this session. Scope: plan 033 at `cc49ef0` plus its edits:
- **Docs:** §3.5, §3.7, §6.1 step 7, §6.6 step 6, §6.8 step 2, §6.9, §12, D-22, TH-23, SP-07, SP-18, SP-23, the key hierarchy, `scope.md`, `using.md`, the integration guide, `scripts/retired-terms.json`.
- **Code:** `src/team/owner.ts` (`#snapshot`, `#reviewedKeys`, `#rotate`), `src/team/membership.ts` (a comment), `src/ports.ts`, `src/browser/indexeddb-local-key-store.ts`, `src/testing/memory-local-key-store.ts`, `src/account/member-custody.ts` (`recordVaultAnchor`), `src/account/recovery.ts` (the owner-anchor repair), `src/account/vault.ts` (`unlockWithPin`, `recover`), `src/browser/take-link-key.ts` (a comment).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test`, `npm run test:fuzz`, `npm run test:browser`, `npm run build` and `npm run test:package` pass (counts in the commit).
- **Properties → protocol.**
  - SP-07's new sentences are §6.1 step 7 with §12 (anchors advance in one step), and §6.6 step 6 (a rotation's reload).
  - SP-23's new Limit line is §6.8 step 2 and §6.9 (a held version missing from the list, a handle below it).
  - SP-18's Limit names submissions, as TH-31 and D-69 allow.
- **Threats → mechanism.**
  - TH-12 and TH-13 hold again: a re-key's retired keys can't come back through a hidden record.
  - TH-14's "items created after the next rotation" holds for the removing owner's own writes.
  - TH-23's refusal by members is scoped to the team session, and the integration guide has the duty.
- **Spec → code.**
  - `#snapshot` refuses a held version missing from the list, so the overview, `reconcile` and `planReconcile`'s D-47 path all see only newer keys as a re-key.
  - `#reviewedKeys` refuses a handle below the held version before `versionOp` runs.
  - `#rotate` checks the reloaded version.
  - Every setter of both stores advances only, and both deliberate lowerings delete first.
  - The wipes cover every throw between opening the key and the vault holding it.
- **Retired wording.** No other copy of "address bar and history" or "copied as a file" is left in `docs/`, `README.md` or `src/`; `check:spec` now refuses them.
- **Tests guard the fixes:** five mutations, each restored, each failing its test (plan 033).
- **Not checked:**
  - the browser adapter in a real browser (Web Locks across tabs);
  - the learning course;
  - doconvoy (047-A, and whether it has a `LocalKeyStore` of its own).

## Findings

### A. A deliberate lowering is two steps

- **Kind:** noted. **Severity:** none. **Disposition:** accepted (no text).
- An owner's anchor (D-54) replaces the vault anchor and the local anchor by deleting, then setting. A context of the same account advancing the anchor between the two steps keeps its value, so the repair would need running again. This only happens during a user's explicit repair, and the result is the D-54 state the repair started from, which is reported. No guarantee changes.

## Stop rule

Nothing to fix. The ledger's 057-A to E are fixed. Clean since 057: 058. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
