# Review 060: change, after plan 034 (review 059's fixes and acceptances)

Mode: `change`, in this session. Scope: plan 034 at `35893be` plus its edits:
- **Docs:** §4.3, §5.11, §6.6 steps 1 and 6, §7.1, SP-07, SP-11, SP-24, TH-37, TH-43, TH-44, D-58, the integration guide, `add-algorithm-suite`.
- **Code:** `src/team/rotation.ts` (`versionOp`), `src/team/owner.ts` (`#rotate`), `src/team/session.ts` (`#catchUp`), `src/account/rotation.ts`, `src/account/vault.ts` (`secureAccount`), `src/account/member-custody.ts` (`openBundles`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test`, `npm run test:fuzz`, `npm run test:browser`, `npm run build` and `npm run test:package` pass (counts in the commit).
- **Properties → protocol.**
  - SP-07's new verification lines are §6.6 step 6 (the record built) and §7.1 step 1 with §6.6 step 1 (catching up to the device's anchor).
  - SP-11's are §5.11 step 1 (the teams re-wrapped) and §4.3 (two wraps for one version).
  - SP-24's new Limit sentence matches review 059 E's reproduction, and TH-43 states the same.
- **Spec → code.**
  - Every write at the current version goes through `#atCurrentVersion`, `replaceInbox` included (it calls `createInbox`), so each one catches up.
  - Every rotation (`approve`, `remove`, `rotate`, `setOwners`, `reconcile`) goes through `#rotate`, so each catches up and checks the stored record.
  - `reconcile`'s single retry on `STALE_VERSION` covers the catch-up's `STALE_VERSION`. An explicit call returns it, as for a server refusal (§9).
  - `secureAccount` re-keys the union of the first listing and the teams re-wrapped. `teamIds`' `missing` still comes from the first listing, which is §5.11 step 3's "no wrap that opens" at that time.
  - `openBundles`' check runs before any maintenance write, and `exportTeamKeys` fails on the same check (one path).
- **Ripple.**
  - No copy of "a rotation doesn't change them" is left; the vault comment is updated.
  - TH-44 and D-58 state the planted PIN wrap, and the integration guide gives the remedy.
- **Tests guard the fixes:** four mutations, each restored, each failing its test (plan 034).
- **Not checked:** the learning course; doconvoy (047-A, the integration guide's new PIN remedy).

## Findings

None.

## Stop rule

Nothing to fix. 059-A to G are fixed or accepted. Clean since 059: 060. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
