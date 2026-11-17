# Plan 033: review 057's fixes

## Context

Review 057 (`adversarial`) found three fixes the action rule requires (A, B, C), text overclaims (D) and a wiping gap (E). The user decided (2026-11-17): fix them.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 057-A: a held version missing from the list, or a handle below it, is `key_mismatch` | Small | Two comparisons; no state | None |
| 057-B: local versions and anchors only advance, compared and written in one step across contexts | Small | A port rule; the browser adapter locks each slot (Web Locks) | An integration's own `LocalKeyStore` implements the rule; doconvoy uses the browser adapter |
| 057-C: a rotation's reload below the version it wrote is `rollback` | Small | One comparison | None |
| 057-D: text | Free | §3.5, §3.7, D-22, key hierarchy, `scope.md`, `using.md`, integration guide, TH-23, SP-18 Limit | Integrators open a member's share link through the team session |
| 057-E: wipe the account key when a registration write fails | Free | Two `try` blocks | None |

## Design

- **A:** the owner's snapshot requires every held version's record in the list, with the roster's keys hash (§6.9); `#reviewedKeys` refuses a handle below the held version, before anything is written (§6.8 step 2). `rekey-awaiting-approval` is then only newer keys. SP-23 Verification.
- **B:** `setAccountKeyVersion`, `setVaultAnchor` and `setAnchor` advance only, atomically for every context sharing the store (§12, §6.1 step 7, `ports.ts`). Lowering on purpose deletes first: the vault anchor and the local anchor after an owner's anchor (D-54). The browser adapter runs the compare and the write under a Web Lock per slot (in-process serialization without Web Locks, §3.7); the memory store advances only. SP-07.
- **C:** `#rotate` checks the reloaded version against the one written: below it, `TRUST_FAILURE` (`rollback`) and the session is `unverified` (§6.6 step 6). SP-07.
- **D:** non-extractable stops scripts, not a copy of the profile (§3.7, key hierarchy, integration guide); `takeLinkKey` clears the address bar and the current history entry, the browser's history may keep it (§3.5, D-22, `scope.md`, `using.md`, the code comment); TH-23's refusal by members holds through the team session, and the integration guide says to open members' links there; SP-18's streaming Limit names submissions. Retired wording added.
- **E:** `unlockWithPin` and `recover` wipe the opened account key if registration fails before the vault holds it.

## Tests

- `member-rekey.test.ts` (A): the server hides an approved re-key's record; `approve` of the retired keys writes nothing, the overview fails, and the owner's own `reconcile` fails, all `key_mismatch`. `fake-store.ts` gains `hideInList` (a list-only hiding; `get` still serves).
- `member-removal.test.ts` (C): the removing owner's session refuses a chain served below its rotation.
- `indexeddb-local-key-store.test.ts` (B): racing writes keep the higher value for all three setters; Web Locks are used per slot when given.
- Five mutations, each restored, each caught: A's snapshot presence, A's handle check (caught once the test asserts nothing was written), C's check, B's compare, B's serialization. E has no test: read only.

## Design review

[Review 057](../reviews/057-adversarial.md).

## Execution notes

- Done as designed. **Change review:** [058](../reviews/058-change-review-057-fixes.md).
