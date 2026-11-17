# Plan 032: review 055's fixes and acceptances

## Context

Review 055 (`adversarial`) found one one-actor fix (A), a recovery-key takeover after a phrase leak (B), and low findings (C to E). The user decided (2026-11-17): **accept and document 055-B**; fix the rest as proposed.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 055-A: a transfer carries the tip the vault verified | Small | One value per entry; no state | None |
| 055-B: accepted | Free | TH-41, D-45, SP-23 Limit, TH-37, the integration guide, a residual | Integrators tell owners to approve a user's re-keys by hand after a phrase leak |
| 055-C, D: text | Free | TH-20, the integration guide, the `rekey-needed` comment | Integrators compare `secureAccount`'s teams with their own list |
| 055-E: `foreign-member-keys` from the consecutive history; §4.2 text | Small | One count | None |

## Design

- **A:** `exportBundles` seals every entry with the verified tip as its floor, whether or not `maintainBundles` wrote the new floor. §3.8 step 2, SP-07 Verification.
- **B:** a proven re-key may carry any recovery key: a thief whose re-key is approved first installs its own, and in that team `secureAccount` with a new phrase doesn't end it; an owner's approval by hand does. TH-41, D-45, SP-23 Limit, TH-37, integration guide, ledger residual.
- **C:** TH-20, integration guide: leave teams the product doesn't know after `secureAccount`.
- **D:** the `rekey-needed` comment and the integration guide name `oldPhrase`; an interrupted `secureAccount` is retried per team.
- **E:** `teamsWithForeignKeys` counts the consecutive history; §4.2: removals hide later versions; duplicates read as `key_mismatch` for owners and for the chain unless the first listed is the pinned one.

## Tests

`key-transfer.test.ts` (A: a refused floor write, then a rollback, refused by the receiver), `member-rekey.test.ts` (E: a record far above the history raises no warning). Two mutations, each caught.

## Design review

[Review 055](../reviews/055-adversarial.md).

## Execution notes

- Done as designed. **Change review:** [056](../reviews/056-change-review-055-fixes.md).
