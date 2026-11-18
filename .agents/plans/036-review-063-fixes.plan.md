# Plan 036: review 063's fixes

## Context

Review 063 (`adversarial`) found a fix the action rule requires, with a decision (A), a small fix (B) and text (C). The user decided (2026-11-18): **option 1 for 063-A**, `reconcile` approves an owner's own re-key only when held and proven; fix the rest.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 063-A: `reconcile`'s own approval needs the recovery proof too | Small | One condition | An owner who re-keys without the phrase approves its own keys by hand (`approve`, after comparing the handle) |
| 063-B: a draft is closed while it seals | Small | One flag | None |
| 063-C: text | Free | TH-04, `using.md`, integration guide | None |

## Design

- **A:** `planReconcile` approves the caller's own re-key only when `selfHeld` has it and the overview's proof is `recovery` (checked against the held keys' recovery key, §4.2); otherwise `owner-rekey` (§6.9 step 2, D-47). `approve` by hand keeps the custody check of §6.5 step 3. `secureAccount`'s re-keys carry the proof, so D-47's purpose stays. SP-22, SP-23.
- **B:** `Draft.seal` sets a sealing flag before its first await; `addPart`, `partRef`, a second `seal` throw; `discard` marks the draft closed and wipes once the seal ends; a failed seal leaves the draft open, as before (§7.1 step 4). SP-01.
- **C:** TH-04 names a re-join after leaving; `using.md` names reads pending at `close()`; the integration guide names the planted recovery wrap's remedy and an owner's unproven own re-key.

## Tests

- `secure-account.test.ts`: after `secureAccount`, with the new wrap and keys hidden, `reconcile` approves nothing and reports `owner-rekey`, nothing written (A).
- `reconcile.test.ts`: an owner's own proven re-key is approved; an unproven one is left to a human and approved by hand (A).
- `reconcile.properties.test.ts`: the caller's own held keys, proven or not (A).
- `key-substitution.test.ts`: the own re-key under test is proven (A).
- `server-view.test.ts`: a second seal and a part during a seal throw; a discard during a seal wipes after it; both items open (B).
- Four mutations, each restored, each caught.

## Design review

[Review 063](../reviews/063-adversarial.md).

## Execution notes

- B's first test awaited the second seal before the discard, so the first seal had already wrapped its key and the discard mutation was missed; a second draft, discarded synchronously, catches it.
- **Change review:** [064](../reviews/064-change-review-063-fixes.md).
