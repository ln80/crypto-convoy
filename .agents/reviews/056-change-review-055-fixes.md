# Review 056: change, after plan 032 (review 055's fixes and acceptances)

Mode: `change`, in this session. Scope: plan 032 at `fff9cd1` plus its edits:
- **Docs:** §3.8, §4.2, TH-20, TH-37, TH-41, D-45, SP-07, SP-23 and the integration guide.
- **Code:** `src/account/member-custody.ts` (`exportBundles`), `src/account/recovery.ts` (`teamsWithForeignKeys`) and `src/account/vault.ts` (a comment).

Read only.

## Checked

- **Baseline.** `check:spec` passes; `npm run typecheck` passes; `npm test` passes (829), `npm run test:fuzz` (29), `npm run build` and `npm run test:package`.
- **Properties → protocol.** SP-07's new verification line is §3.8 step 2 (the floor is the verified tip). SP-23's new Limit sentence is §4.2: a proven re-key's own recovery key is free, and the proof is checked against the held keys only.
- **Threats → mechanism.**
  - TH-41's accepted sentence matches the reproduction in review 055 B.
  - TH-37's qualifier follows from it.
  - TH-20 names the planted team that `secureAccount` carries.
- **Decisions → text.** D-45's "one call ends a phrase leak" is qualified; TH-11's disposition refers to D-45 and TH-41 without restating the claim. No other copy of the claim is left in `docs/` or the guides.
- **Spec → code.**
  - The transfer's floor is the verified tip in `exportBundles`, as §3.8 now says.
  - `teamsWithForeignKeys` counts the consecutive history, as §4.2 says.
  - A `null` entry no longer raises `foreign-member-keys` (it has no version); it raised one since review 049 F, and the change matches §4.2's "a record with no usable version is left out".
- **Tests guard the fixes:** two mutations (A's floor, E's count), each restored, each failing its test.
- **Not checked:** the learning course; doconvoy (047-A, plus the new guide duties: leave unknown teams after `secureAccount`, and owners re-approving after a phrase leak).

## Findings

None.
