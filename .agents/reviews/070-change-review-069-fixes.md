# Review 070: change, after plan 039 (review 069's fixes)

Mode: `change`, in this session. Scope: plan 039 at `32d263d` plus its edits:
- **Docs:** §9 (`UNSUPPORTED_VERSION`), §12 (`vault.leaveTeam`, `vault.lock`), D-58, TH-46, SP-01's verification, `using.md`, the integration guide.
- **Code:** `src/account/vault.ts` (`lock`, `#hold`, `#release`, `#use`, `#replace`, every method taking the account, `leaveTeam`), `src/content/opened.ts` (`partStream`, `withKeyCopy`), `src/content/items.ts`, `src/content/inbox.ts`, `src/team/session.ts` (`close`, `#forgetKeys`, `#requireUsable`).

Read only.

## Checked

- **Baseline.** `check:spec` passes; typecheck, `npm test`, `npm run test:fuzz`, `npm run test:browser`, `npm run build` and `npm run test:package` pass.
- **Spec → code.**
  - Every vault method that uses the account key after an await holds it: `confirmRecoveryPhrase`, `changePin`, `listDevices`, `revokeDevice`, `rotate`, `secureAccount`, `warnings`, `createTeam`, `joinTeam`, `openTeam`, `exportTeamKeys`, `rekey`, `leaveTeam`. `beginRecoverySetup` uses no key; `status` reads only whether one is held; `unlock`, `unlockWithPin` and `recover` own the key they open until `#open`.
  - `#release` wipes only an account the vault no longer holds; `lock()` wipes only one no call holds: each key is wiped once, by whichever comes last.
  - `#replace` adopts the rotated version only when the vault still holds the account the rotation started from.
  - Both stream openers (items, submissions, so link shares too) go through `withKeyCopy`; `partStream`'s body calls the opener before its first await.
  - Internal reloads and `#markUnverified` use `#forgetKeys`; only the public `close()` closes the session.
- **Ripple.** `using.md`'s `close()` and `partStream` sentences match the new behaviour; §12 lists `lock()` and `leaveTeam`'s refusal; TH-46 and D-58 state the accepted unknown-version case, and §9 its answer.
- **Tests guard the fixes:** five mutations, each restored, each failing its test (plan 039).
- **Not checked:** the learning course; doconvoy (047-A).

## Findings

None.

## Stop rule

Nothing to fix. 069-A to C are fixed (C3 accepted, documented). Clean since 069: 070. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
