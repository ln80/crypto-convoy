# Review 064: change, after plan 036 (review 063's fixes)

Mode: `change`, in this session. Scope: plan 036 at `9cabf7a` plus its edits:
- **Docs:** §5.11 step 3, §6.8 (proven re-keys), §6.9 (reconcile step 2, rules), §7.1 step 4, §12 (`draft.seal`), D-31's list, D-47, SP-22, SP-23, TH-04, TH-41, the key hierarchy (member keys), `using.md`, the integration guide.
- **Code:** `src/team/membership.ts` (`planReconcile`), `src/content/draft.ts` (`seal`, `discard`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test` (849), `npm run test:fuzz` (29), `npm run test:browser` (12), `npm run build` and `npm run test:package` pass.
- **Properties → protocol.** SP-22's property and Limit and SP-23's owner line say "held and proven", as §6.9 step 2 and D-47 do; TH-41's disposition matches.
- **Spec → code.**
  - The overview's `proof` for the caller is computed by `proofOf` against the held keys' recovery key, the same check members' re-keys use; `planReconcile` requires it with `selfHeld`.
  - `approve` keeps §6.5 step 3 (newest held bundle, any proof): the hand approval the integration guide describes.
  - Every path that adds a part or a reference goes through `#open()`, which throws while sealing; `seal` passes a copy of the manifest.
- **Ripple.** Every "approves keys it holds" sentence about an owner's own `reconcile` now says proven, or is about `secureAccount`'s re-keys, which are proven (§5.11, the key hierarchy's lifecycle). §5.11 step 3 now points at the hand approval.
- **Tests guard the fixes:** four mutations, each restored, each failing its test (plan 036).
- **Not checked:** the learning course; doconvoy (047-A; an owner's own unproven re-key now needs a hand approval there).

## Findings

None.

## Stop rule

Nothing to fix. 063-A to C are fixed. Clean since 063: 064. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
