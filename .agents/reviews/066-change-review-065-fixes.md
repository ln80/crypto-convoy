# Review 066: change, after plan 037 (review 065's fixes)

Mode: `change`, in this session. Scope: plan 037 at `5dc1e4b` plus its edits:
- **Docs:** §5.7 step 4, §5.11 step 1, §6.9 (own re-key), D-47, D-58, SP-06, SP-22, TH-05, TH-12, TH-13, the key hierarchy (rotation), `using.md`, the integration guide.
- **Code:** `src/account/rotation.ts` (`rotateAccount`'s per-team limit), `src/account/recovery.ts` (`heldVersion`), `src/account/vault.ts` (`secureAccount`, `leaveTeam`), `src/account/member-custody.ts` (`currentOwners`), `src/content/draft.ts` (`addPartStream`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test`, `npm run test:fuzz` (29), `npm run test:browser` (12), `npm run build` and `npm run test:package` pass.
- **Properties → protocol.** SP-22's new Limit sentences match §5.11 step 1 and D-47's consequence; TH-12 and TH-13 cite the same rule; SP-06's new Limit matches TH-05 and §7.1's retry.
- **Spec → code.**
  - The limit is computed over the rotation's own listing, from the newest opened bundle's floor and the vault anchor, or the owner's anchor for the team: the roots `rekeyTeam` uses, so the server can't show the check one listing and the rotation another.
  - No roster entry or a failing chain leaves the limit undefined: the team is re-wrapped whole, as before, and its re-key fails on the same roots (§5.11 step 3).
  - `rotate` passes no limit: §5.7 unchanged for it.
  - `leaveTeam` passes its one listing to `currentOwners`; `currentOwners` has no other caller.
  - Both drafts (items, submissions) share `Draft`, so the stream check covers both.
- **Ripple.** "Re-wraps every" sentences: §5.7, the key hierarchy and D-58 now name `secureAccount`'s exception; scope rule 3 and D-03 speak of the rotation in general and still hold. The 063 A test's held bundles and the TH-20 test's outcome changed with the rule (plan 037's notes).
- **Tests guard the fixes:** five mutations, each restored, each failing its test (plan 037).
- **Not checked:** the learning course; doconvoy (047-A).

## Findings

None.

## Stop rule

Nothing to fix. 065-A to D are fixed (A: option 1, the user's decision; the member and session variants accepted in SP-22's Limit and TH-13). Clean since 065: 066. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
