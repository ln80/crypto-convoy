# Review 048: change, after plan 029 (invite proofs, D-68)

Mode: `change`, in this session. Scope: plan 029's edits to `docs/` (D-68, D-32, D-59's Consequence, AS-06, TH-04, TH-37, TH-43, SP-24, the key hierarchy, protocol §1, §3.5, §4.2, §4.11, §6.4, §6.5, §6.9, §12–§14, `integration.md`, `using.md`, `scope.md`), and the code: `src/encoding/labels.ts`, `src/encoding/link.ts`, `src/records/member-keys.ts`, `src/account/member-custody.ts`, `src/account/vault.ts` (`joinTeam`), `src/team/owner.ts` (`createInvite`, the snapshot), `src/team/membership.ts`, `src/team/session.ts` and `src/browser/take-link-key.ts` (doc comments), at `ceb940c` plus plan 029. Read only, except the text edits listed at the end.

## Checked

- **Baseline.** `check:spec` passes; `npm run typecheck` passes; `npm test` passes (812 tests, 48 files); `npm run build` and `npm run test:package` pass; `npm run test:fuzz` passes (29, with the invite decoder and any `invite` field).
- **Properties → protocol.** Each sentence of SP-24:
  - "only when the account holds no version yet": §4.2 reader checks and §6.9 (`awaiting-approval` only); code: `proofOf` checks the status first (`src/team/membership.ts`).
  - "the ticket verifies with an owner in the current version's owner list": §4.2; code: `inviteIssuer(newest, snapshot.ownerKeys)`, with `ownerKeys` from `current.owners` (`src/team/owner.ts`, `#snapshot`).
  - "the invite key signed exactly that record's keys, team and account": §4.2 (`keysPayload`); code: `verify(..., "member-keys-invite", keysFields(record), ...)`.
  - "A joiner refuses an invite whose ticket no owner of the verified chain's tip signed, and writes nothing": §6.4; code: `ticketSigner(suite, tip.owners, …)` before `newMemberKeys`.
  - "A proof never approves anything": §6.9's rules unchanged; `planReconcile` sends `awaiting-approval` to a human whatever the proof.
  - Each Limit (link possession, stripping, a rewritten link, re-key or removal of the issuer, a withheld record hiding `invite-shared`) names behaviour the code has, and three of them are tests.
- **Threats → mechanism.** TH-04's new disposition: "the joiner verifies the chain from the link's anchor" (test: a forged team at join, `chain_conflict`, nothing written); "the owner sees the joiner's keys signed by an invite key an owner vouched for, which the server can't produce" (tests: server keys under the account, a proof copied onto other keys, account or team, a stripped proof). TH-37: a session thief's keys without the link read unproven (same tests: the thief is whoever publishes without the seed). TH-43: the Limit test (two accounts proving with one link, `invite-shared`).
- **Every security test guards its rule** (mutations, each restored): the reader skipping the ticket (3 tests fail), skipping the invite signature (1), counting an invite for any status (1), no `invite-shared` (1), the join skipping the ticket (3), the join dropping the proof (5), the join ignoring the invite's anchor (1, once the test asserted `chain_conflict`: without the anchor the ticket check still refused the forged team, with `bad_signature`, which hid the mutation).
- **Vectors.** `invite.v1.json` from an independent generator (`test/vectors/generate/invite.mjs`, plain libsodium and its own encoder); `test/compatibility/invite.vectors.test.ts` replays the value, the invite key, the ticket (byte for byte), five records and nine refused values.
- **Decisions → text.** D-32's mechanism ("join secret", `autoApproveInvites`) and the old invite wording ("carries only the team's anchor", "`team.inviteAnchor()` in the invite link") are in `retired-terms.json`, allowed only in D-32 and D-68; no match elsewhere. "invite proof" is live vocabulary again.
- **Spec → code.** §3.5 and `decodeInvite` agree (prefix, version ≥ 1, 32/32/64 bytes, no trailing bytes). §4.2's shape rule (a non-Ed25519 `invite.publicKey` makes the record malformed, as every signing key a record carries) was aligned to the code's `readSigningKey` during the plan. `joinTeam` wipes the seed and the invite secret key in a `finally`; read, not tested (JavaScript can't prove erasure).
- **Custody (D-03).** `createInvite` runs in the team session with the owner's signing key the session already holds; the invite's secret key never reaches the vault or the application. `joinTeam` runs in the vault, which already makes member keys. No raw key crosses the API: `createInvite` returns a link value, as `shareLinkKey` does.
- **Not checked:** the learning course (`learning/course`, local): it describes D-32 as deferred and invites as a bare anchor, for the `maintain-course` skill; doconvoy, which still builds links from `inviteAnchor()` (047-A and its migration are doconvoy's).

## Findings

### A. A server can make `invite-shared` name an account that never used the link

- **Kind:** forgeable input (detection only). **Severity:** low (a warning an owner reads; no access changes). **Actors:** A2, or anyone who saw a proven record (records are public). **Disposition:** accept and document.
- **Where:** §6.9, `invite-shared`: counts any published record carrying the same invite public key. The server, or a member, can copy a proven record's `invite.publicKey` onto a record of its own (it fails as a proof, the field is still there), so the warning fires on a link nobody else used.
- **Evidence:** read (`sharedInvites` compares `invite.publicKey` on every published record, proven or not).
- **Text:** §6.9 says the warning counts any record carrying the key, "a record copying it included: a hint to look, not proof of reuse". Edit below.

## Edits applied after this review

- A: §6.9's `invite-shared` sentence.
