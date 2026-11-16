# Review 050: change, after plan 030 (review 049's fixes, D-69)

Mode: `change`, in this session. Scope: plan 030's edits at `5ddcb27` plus plan 030:
- **Docs:** D-69, D-13, D-15, SP-03, SP-05, SP-18, SP-24, TH-03, TH-06, TH-23, TH-31, TH-38, the key hierarchy, protocol §1, §3.4, §3.5, §6.7 and §12, `scope.md`, `integration.md`, and `AGENTS.md` rule 10.
- **Code:**
  - `src/account/vault.ts`: ids, `joinTeam` order, the PIN upgrade, `status()`;
  - `src/account/recovery.ts`, `src/account/member-custody.ts`, `src/account/pin-key.ts`;
  - `src/team/session.ts`, `src/team/receiver.ts`;
  - `src/content/inbox.ts`, `src/content/items.ts`, `src/content/link-client.ts`;
  - `src/records/submission.ts`, `src/records/transfer.ts`, `src/encoding/link.ts`.

Read only, except the two spec lines listed at the end.

## Checked

- **Baseline.** `check:spec` passes; `npm run typecheck` passes; `npm test` passes (817), `npm run test:fuzz` (29), `npm run build` and `npm run test:package`.
- **Properties → protocol.**
  - SP-03's new Limit (a submission bound to its inbox and id, never to a sender) is §4.9 (the clear `publicKey`) and §7.5.
  - SP-05's qualifier and Limit (clients rooted below a removal) are §6.1 and §6.7.
  - SP-18's streamed-read Limit is §3.4's new sentence.
  - SP-24's two new Limits are §6.4 (the ticket against the tip served) and TH-38.
- **Threats → mechanism.** TH-31 now names A2, and D-69 says why. TH-38's removed-owner case is review 049 B's reproduction. TH-06 points submissions to TH-31.
- **Decisions → text.** D-69 rejects dropping `publicKey`, with the product reason. "Refused for every later version" is qualified wherever it appears: TH-03, SP-05, the key hierarchy (twice), §6.7 and D-13. No unqualified copy is left.
- **Spec → code.** Each fix matches its sentence:
  - §1 now says writers check ids, and the code checks them at every writer: `createVault`, `createTeam`, `joinTeam`, `rekey`, `openTeam`, `exportTeamKeys`, `leaveTeam`, `createTeamKeyReceiver`, `createInbox`, `replaceInbox`, the item draft's seal, `beginSubmission` and the submission draft's seal.
  - §12 says `status()` can throw `rollback`.
  - §5.4's "the unlock stands" now also holds when the store refuses the upgrade's write.
- **Tests guard the fixes.** Five mutations, each restored, each failing its test:
  - G: the upgrade back in the registration batch;
  - H: `status()` reading the version raw;
  - E: no check in `createTeam`, and none in the item seal;
  - F: the unguarded list read.
- **Wipes (049-I).** Read, not tested: JavaScript can't prove erasure. Each failure path review 049 listed now zeroes its secret:
  - the invite buffers;
  - `openTransfer`'s read secrets;
  - `receiver.openTeam`'s opened and derived keys;
  - `openEnvelope`'s content key;
  - `openedItem`'s item key;
  - `derivePinKey`'s PIN, Argon2id output and blind;
  - `openBundles`' bundles.

  `samePhrase` compares hashes with `suite.equal`. `joinTeam` decodes both link values before deriving the invite key.
- **Not checked:**
  - the learning course;
  - doconvoy (047-A; and D-69, which needs nothing from it);
  - whether an integration relies on `status()` never throwing (it is documented now).

## Findings

None.

## Edits applied after this review

- §1's id row: writers check ids as readers do.
- §12: `status()` throws `rollback`.
