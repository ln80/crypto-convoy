# Review 046: change, after plan 028 (`inboxLinkKey`, D-67)

Mode: `change`, in this session. Scope: plan 028's edits to `docs/` (D-67, §7.4, §12's interface list, SP-14, TH-21, TH-30, TH-50, `integration.md`, `using.md`), `src/team/session.ts`, `src/records/inbox.ts`, `test/security/inbox.test.ts`, at `37958b3` plus plan 028. Read only.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (781 tests). Ledger: review 045 recorded, no open finding.
- **Properties → protocol.** SP-14's new Limit sentence: the server alone can't change the shown key (§7.4 "Showing an inbox's link again", §4.9's wrap context binding `publicKey` and the ids, §8 step 3), a key holder with the server can (§7.4, TH-50). Its Verification names tests that exist and pass.
- **Threats → mechanism.** TH-21's new sentence: `inboxLinkKey` runs `parseInbox` (ids), the unwrap and the recomputed key; the tests "refuses a record whose public key the server changed" and "refuses another inbox's record" produce `DECRYPTION_FAILED` and `TRUST_FAILURE` `context_mismatch`. TH-50 and TH-30: the Limit test shows the forged record's key returned, for an inbox created after the removal.
- **Decisions → text.** Searched `docs/` and `README.md` for the retired duty ("build once", "never rebuild", "only from `createInbox`"): left only in D-67's Problem, allowed by `retired-terms.json`. `key-hierarchy.md` (the inbox lifecycle) says the public key is in the link, still true. `README.md` doesn't mention inbox links.
- **Spec → code.** §7.4 and the code agree: no `ready` precondition, `NOT_GRANTED` above the version held, the secret key wiped on success and failure (`openInboxKey`).
- **Not checked:** the learning course (`learning/course`, local, outside `docs/`): it may describe the old duty; for the `maintain-course` skill.

## Findings

None.
