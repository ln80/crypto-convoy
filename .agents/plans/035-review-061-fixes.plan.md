# Plan 035: review 061's fixes

## Context

Review 061 (`adversarial`) found four fixes the action rule requires (A, B, C, E), a decision (D) and text (F). The user decided (2026-11-18): **catch up (option 1) for 061-D**; fix the rest.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 061-A: an owner's own keys count only as its session's newest bundle | Small | One comparison | None |
| 061-B: keys below any version held in a roster down to version 1 are refused | Small | One maximum over rosters; the older records fetched once per session, as `outdated` already does | None |
| 061-C: `warnings()` keeps the other warnings without a recovery wrap | Small | None | None |
| 061-D: `createInvite` and `inviteAnchor` catch up first | Small | One port read; both become async | Integrations `await` them (doconvoy, 047-A), before the first release |
| 061-E: `remove` refuses the caller's own id | Small | One check | None |
| 061-F: text | Free | `using.md`, TH-04, TH-38, TH-43, SP-24, key hierarchy, §5.10, §6.6, §7.1, integration guide | None |

## Design

- **A:** `#holdsOwn` and the snapshot's `selfHeld` use the newest of the session's bundles only (§6.5 step 3, §6.9, D-47). SP-22, SP-23.
- **B:** `#heldVersions` takes, per account, the highest `memberKeysVersion` in any roster of the chain down to version 1 (pinned by hash, §6.2); the snapshot and `#reviewedKeys` refuse newest listed keys below it (`key_mismatch`, session `unverified`). SP-12.
- **C:** `recovery-not-set-up` is added first to the warnings, which are then computed as before; the checks needing a recovery key are skipped (§12). SP-11.
- **D:** both read the local anchor and reload when it is above the session's version, as writes do (§6.4 step 1, §7.1 step 1); `createInvite` checks the owner list again after. SP-24 Limit, D-68.
- **E:** `remove` throws `MALFORMED_RECORD` when the list names the caller (§6.6 step 1). SP-07.

## Tests

- `secure-account.test.ts`: after `secureAccount`, the thief's re-wrapped keys aren't approved by `reconcile` or `approve` when the new keys are hidden (A); deleting the recovery wrap keeps `foreign-member-keys` (C).
- `member-rekey.test.ts`: an `outdated` account's retired keys, with the newer record hidden: the overview and `approve` are `key_mismatch`, nothing written (B).
- `member-removal.test.ts`: a stale context's invite and anchor are at the device's anchor version (D); removing oneself is refused, nothing written (E).
- Eight mutations (two each for A, B, D; one each for C, E), each restored, each caught.
- Call sites updated to `await` (D).

## Design review

[Review 061](../reviews/061-adversarial.md).

## Execution notes

- B first used the loaded chain only; a session opened from an anchor above the removal doesn't load the older rosters, so the reviewer's case passed. It now reaches version 1, as the `outdated` check does.
- **Change review:** [062](../reviews/062-change-review-061-fixes.md).
