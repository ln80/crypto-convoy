# Plan 038: review 067's fixes

## Context

Review 067 (`adversarial`) found plan 037's re-wrap limit steerable by the server both ways (A, a decision), a write stored under a zero key when `close()` or a reload lands mid-write (B, high) and text (C). The user decided (2026-11-18): **option 1 for 067-A**, revert the limit and accept 065-A with its premise corrected; fix the rest.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 067-A: revert plan 037's re-wrap limit; 065-A accepted (A7 or A9 with A2) | Free (a revert) | Minus one rule, one chain load per team | None |
| 067-B: each call gets its own copy of a team key, wiped after | Small | None in the protocol | None |
| 067-C: text | Free | `using.md`, D-65, TH-28 | None |

## Design

- **A:** `secureAccount` re-wraps every wrap that opens, as before plan 037 (§5.7, §5.11 step 1). 065-A is a combined attack, accepted with its session and member variants: D-47, §6.9, §5.11 step 3, SP-22's Limit, TH-12, TH-13 say a proven re-key copied while pending is approved while the server hides the newer one, after `secureAccount` too. TH-28 names a held wrap withheld while an older one opens: re-keyed from the older, the withheld keys lost. Retired wording in `scripts/retired-terms.json`. The direction guide's rule: no rule for a combined-actor finding that opens a one-actor one.
- **B:** `#teamKey` returns a copy, or `DECRYPTION_FAILED` when the session closed meanwhile; every caller wipes its copy (`#withTeamKey`, `TeamOwner.#rotate`); `close()` and reloads wipe only the cache (§7.1, §6.6, SP-01).
- **C:** `using.md` (calls in flight complete after `close()`; `NOT_GRANTED` on a `ready` session is a record the server altered); D-65 (a sole owner's leave leaves no owner).

## Tests

- `secure-account.test.ts`: 065 A's test becomes the Limit test; 063 A's held bundles back to `[2, 1]`.
- `record-archive.test.ts`: back to the TH-20 outcome before plan 037.
- `server-view.test.ts`: `close()` at every microtask depth of a seal, an inbox and a rotation: no stored record opens with zeros, and a member holding only the newest version reads the first item.
- Mutations: no copy (all, items, rotation only), each caught.

## Design review

[Review 067](../reviews/067-adversarial.md).

## Execution notes

- **Change review:** [068](../reviews/068-change-review-067-fixes.md).
