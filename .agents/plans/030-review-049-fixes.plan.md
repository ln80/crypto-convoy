# Plan 030: review 049's fixes and text

## Context

Review 049 (`adversarial`, four fresh-context reviewers) found one one-actor finding and several small ones. The user decided (2026-11-16):

- **049-A** (the server seals submissions with the `inbox` record's public key) is **accepted and documented**, not fixed. The fix the review proposed (drop `publicKey` from the record) would stop the product's server from building request links and reminders from the stored record, which are core features. And for that product it would change nothing: its server delivers every request link, so it holds every inbox key anyway (TH-21). No mitigation that keeps server-built links stops the server sealing to them: whatever builds the link can seal to it.
- **049-E to I** (small fixes) and **049-B, C, D, J** (text): approved.

## Gate (hardening direction)

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| D-69 (049-A accepted) | Free | Text: a decision, SP-03 Limit, TH-06, TH-31, the integration guide | None |
| 049-E: writers check ids | Small | One check per operation taking an id; `MALFORMED_RECORD` | Integrators: an invalid id fails at the call instead of producing a record no reader opens |
| 049-F: list entries read safely | Small | Two reads guarded | None |
| 049-G: a refused PIN-upgrade write leaves the unlock standing | Small | The upgrade committed apart; a refusal sets the existing `pin-upgrade-failed` warning | Users: no locked-out retries that spend two evaluations |
| 049-H: `status()` checks the account-version floor | Small | One check; `TRUST_FAILURE` (`rollback`) | Integrators: `status()` can throw what `unlock()` already throws |
| 049-I: wipes, constant-time phrase comparison, `joinTeam` decode order | Small | Wipes in failure paths; no new state | None |
| 049-B, C, D, J: text | Free | Text | None |

## Design

### D-69: The inbox record keeps its public key; the server can seal submissions

Problem, decision, rejected (drop the field; a link-only secret), consequence: see [decisions.md](../../docs/decisions.md#d-69-the-inbox-record-keeps-its-public-key-the-server-can-seal-submissions).

### Docs

- **049-A:** D-69; SP-03 Limit (a submission is bound to its inbox and id, not to a sender: anyone with the inbox public key, the server included, can seal one under any id, a genuine one replaced where the content store allows it); TH-06 (submissions: TH-31); TH-31 (actors A10 and A2; impact names a replaced submission); integration guide (never present a submission as coming from a person on the library's word; keep submission records write-once).
- **049-B:** TH-03 and its index row, §6.7, key hierarchy ("refused for every later version" → by clients rooted at or above the removal); TH-38 (actor: a current owner's key, or one removed since, for clients rooted below the removal); SP-24 Limit and the integration guide (after removing an owner, make new invite links).
- **049-C:** SP-24 Limit (a server can cut the chain at the anchor; owners then see the join unproven).
- **049-D:** §3.4, SP-18 Limit, TH-23 (streamed reads: chunks authenticated by the item key, which share links carry; the manifest hash only at the end).
- **049-J:** §3.5 (the 32-byte kinds are told apart by the caller); D-15's Consequence and `AGENTS.md` rule 10 (through the API; a caller holding the vault can export to a receiver of its own, TH-39); the integration guide (`STORE_ERROR`'s `cause` is the port's own error).

### Code

- **E:** `checkId` before anything is built in `createVault` (accountId), `createTeam`, `joinTeam`, `rekey`, `exportTeamKeys`, `openTeam`, `createInbox`, `replaceInbox`, the item draft's `seal(itemId)`, the submission draft's `seal(submissionId)`.
- **F:** `nextMemberKeysVersion` and `teamsWithForeignKeys` read `memberKeysVersion` only from an object, else `MALFORMED_RECORD`.
- **G:** `unlock` commits the device registration, then the PIN wrap upgrade apart; a refused upgrade write sets `#upgradeFailure`.
- **H:** `status()` reads the account key version through the floor check.
- **I:** wipes on the failure paths review 049 listed; `samePhrase` compares hashes with `suite.equal`; `joinTeam` decodes every link value before any derivation or read.

### Tests

- E: an invalid id (too long, a NUL byte) at each writer is `MALFORMED_RECORD`, nothing written (`test/security/partial-decrypt.test.ts` or a new SP-18 file).
- F: a `null` entry in the team's `member-keys` list: `joinTeam` throws `MALFORMED_RECORD`, never `TypeError`.
- G: `test/security/pin-hardening.test.ts`: a store refusing the upgrade write: the unlock stands, one evaluation, `pin-upgrade-failed` reported.
- H: `test/security/account-rotation.test.ts`: after `rotate`, a server answering null makes `status()` throw `TRUST_FAILURE` (`rollback`).

## Design review

[Review 049](../reviews/049-adversarial.md) found and scoped each fix.

## Execution notes
- **Docs (2026-11-16).** D-69; SP-03, SP-05 (qualifier and Limit), SP-18 (Limits), SP-24 (two Limits); TH-03, TH-06, TH-23, TH-31, TH-38 and their index rows; key hierarchy; D-13, D-15; protocol §1 (writers check ids), §3.4, §3.5, §6.7, §12 (`status()` throws `rollback`); `scope.md` (two lines on what a malicious server can still do); `integration.md` (submissions have no author, new invite links after removing an owner, `STORE_ERROR`'s cause); `AGENTS.md` rule 10.
- **Code.** E: `checkId` at every writer, including `leaveTeam` and `createTeamKeyReceiver`. F: guarded list reads; in `teamsWithForeignKeys` an entry that isn't a record counts as foreign. G: the upgrade committed after the registration, apart. H: `status()` through `currentVersion`. I: wipes on the listed failure paths, `samePhrase(suite, …)` over hashes, `joinTeam` decodes both values before deriving.
- **Tests.** `partial-decrypt.test.ts` (ids at every writer, a `null` list entry), `pin-hardening.test.ts` (refused upgrade write), `account-rotation.test.ts` (`status()` rollback). Five mutations, each caught.
- **Change review:** [050](../reviews/050-change-review-049-fixes.md): nothing.
