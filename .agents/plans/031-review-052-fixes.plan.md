# Plan 031: review 052's fixes; invites bound to an account

## Context

Review 052 (`adversarial`) found two fixes the action rule requires (A, C), an invite design gap (B), and text (D to F). The user decided (2026-11-16): **bind invites to the invitee's account** (052-B, option 2).

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 052-A: the caller's own keys approved only when its session holds them, in every rotation | Small | One check; the overview no longer offers them | None |
| 052-B: `createInvite({ accountId })` | Small | An optional field in the ticket's signed payload (unreleased), `inviteBound` in the overview, a join-side refusal for another account's invite | Integrators pass the invitee's account when known |
| 052-C: consecutive keys versions | Small | One list rule; numbering from the consecutive history | None |
| 052-D: one stream encoding; text | Small | One reader check; §2, §5.1 text | None |
| 052-E, F: text | Free | Integration guide, TH-38 | Owners confirm removals from another owner's client |

## Design

- **A:** `TeamOwner.#recipients` refuses an approved record of the caller's account unless `ownKeys()` holds those keys (`TRUST_FAILURE`, `key_mismatch`); the overview's `rekeys-awaiting-approval` leaves the caller out unless `selfHeld` has the version. §6.5 step 3.
- **B:** ticket = `sign(ownerSigningKey, "invite-ticket", teamId, bytes invitePublicKey, optional<string> invitee)`. `ticketSigner` tries the record's (or the joiner's) account, then unbound. `inviteIssuer` returns `{ issuer, bound }`. D-68 amended; §3.5, §4.2, §6.4, §6.9, §12; SP-24, TH-37, TH-43; the integration guide. `invite.v1.json` regenerated (unreleased) with bound cases.
- **C:** `consecutiveVersions` and `consecutiveEntries` (`src/records/member-keys.ts`) on raw entries, garbled ones included (D-58); `parseListedMemberKeys` and `nextMemberKeysVersion` use them. An entry with no usable version no longer blocks a join (supersedes review 049 F's `MALFORMED_RECORD`). §4.2, §5.9.
- **D:** `ChunkReader` refuses an empty `FINAL` after a piece; §3.4. §5.1 (identity or invalid element: `bad_signature`), §2 (non-canonical X25519 accepted, pinned). The Argon2id allocation error (unverified) is left for the audit brief.
- **E:** §6.9 and the integration guide: a recovery proof never stands for an owner's re-key.
- **F:** TH-38 and the integration guide; residual row.

## Tests

`key-substitution.test.ts` (A), `invite-proof.test.ts` (B), `partial-decrypt.test.ts` (C, D), `invite.vectors.test.ts` (bound tickets). Five mutations, each caught.

## Design review

[Review 052](../reviews/052-adversarial.md).

## Execution notes

- Done as designed. 049-F's test now expects a join to succeed past a `null` entry: leaving it out is both safer and simpler than failing.
- **Change review:** [053](../reviews/053-change-review-052-fixes.md).
