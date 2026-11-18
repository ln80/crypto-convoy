# Review 068: change, after plan 038 (review 067's fixes)

Mode: `change`, in this session. Scope: plan 038 at `afc2378` plus its edits:
- **Docs:** §5.7 step 4, §5.11 steps 1 and 3, §6.9 (own re-key), D-47, D-58, D-65, SP-22, TH-12, TH-13, TH-28, the key hierarchy (rotation), `using.md`, the integration guide, `scripts/retired-terms.json`.
- **Code:** `src/account/rotation.ts` and `src/account/recovery.ts` (back to `5dc1e4b`), `src/account/vault.ts` (`secureAccount`), `src/team/session.ts` (`#teamKey`, `#withTeamKey` and its callers), `src/team/owner.ts` (`#rotate`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test`, `npm run test:fuzz`, `npm run test:browser`, `npm run build` and `npm run test:package` pass.
- **Revert complete.** `git diff 5dc1e4b -- src/account` holds only 065-C's single listing; no doc names the limit (the retired wording check covers its three phrasings).
- **Properties → protocol.** SP-22's Limit, TH-12, TH-13 and D-47 say the same: a proven re-key copied while pending is approved while the server hides the newer one, after `secureAccount` too, nothing reports it until the newer keys are listed. TH-28 matches what `secureAccount` reports when a held wrap is withheld and an older opens.
- **Spec → code.**
  - Every use of a team key outside the cache goes through `#withTeamKey` or wipes its copy (`TeamOwner.#rotate`); `openPreviousKey` reads the cache inside `#teamKey`, before the copy; nothing keeps a copy past its call (`openSubmissionRecord` wipes the inbox key and keeps the content key only).
  - A session closed while `#teamKey` awaits throws `DECRYPTION_FAILED` before anything is written, as `using.md` says of later calls.
- **Ripple.** `using.md`'s `close()` sentence now says calls in flight complete; the integration guide's post-`secureAccount` check cites TH-28 instead of the reverted rule.
- **Tests guard the fixes:** three mutations, each restored, each failing the sweep test (plan 038).
- **Not checked:** the learning course; doconvoy (047-A).

## Findings

None.

## Stop rule

Nothing to fix. 067-A to C are fixed (A: reverted, 065-A accepted, the user's decision). Clean since 067: 068. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
