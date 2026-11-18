# Review 062: change, after plan 035 (review 061's fixes)

Mode: `change`, in this session. Scope: plan 035 at `324e745` plus its edits:
- **Docs:** §5.10, §6.4 step 1, §6.5 step 3, §6.6 step 1, §6.9, §7.1 step 1, §12, D-47, D-68, TH-04, TH-38, TH-43, SP-24, the key hierarchy (invite key), `using.md`, the integration guide.
- **Code:** `src/team/owner.ts` (`createInvite`, `remove`, `#holdsOwn`, `#heldVersions`, `#reviewedKeys`, `#snapshot`), `src/team/session.ts` (`inviteAnchor`), `src/account/vault.ts` (`warnings`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test` (846), `npm run test:fuzz` (29), `npm run test:browser` (12), `npm run build` and `npm run test:package` pass.
- **Properties → protocol.** SP-24's new Limit lines match §6.4 step 1 and TH-43; D-47's "newest bundle" matches §6.5 step 3 and §6.9's reconcile step 2; §6.9's `outdated` sentence names the same fetch as the existing `outdated` check.
- **Spec → code.**
  - Every own-keys approval path (`approve`, `rotate`, `setOwners`, `reconcile`) goes through `#recipients` → `#holdsOwn`, and the overview's offer through `selfHeld`: both use `newestOwn`.
  - `#reviewedKeys` runs for every approval, so B covers `approve`, `setOwners` and `reconcile`; the snapshot covers `overview` and `reconcile`'s plan.
  - `createInvite` checks the owner list before and after the catch-up: an owner removed in another context gets `NOT_AN_OWNER`. A reload's trust failure leaves the session `unverified`, and the next call throws.
  - `warnings()` returns after the foreign, upgrade-failure and PIN warnings when the recovery wrap is absent; `rekey-needed` and `recovery-key-mismatch` need a wrap, as before.
  - `remove` refuses the caller's id before any read.
- **Ripple.** No `createInvite` or `inviteAnchor` call without `await` in `src/`, `test/` or `docs/`; §12 lists both as `Promise<string>`. The §5.11 step 3 sentence about failed teams still holds: an un-re-keyed team's newest bundle may be one the vault re-wrapped.
- **Tests guard the fixes:** eight mutations, each restored, each failing its test (plan 035).
- **Not checked:** the learning course; doconvoy (047-A, now with the `await`).

## Findings

None.

## Stop rule

Nothing to fix. 061-A to F are fixed. Clean since 061: 062. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
