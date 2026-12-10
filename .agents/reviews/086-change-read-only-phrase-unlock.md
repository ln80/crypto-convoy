# Review 086: change, `unlockWithPhrase` (D-70)

Mode: `change`, in this session. Scope: commit `3e7bf83` on `feat/read-only-phrase-unlock`: `Vault.unlockWithPhrase` and the `#openRecoveryWrap` it shares with `recover` (`src/account/vault.ts`), the D-70 tests in `test/security/recovery.test.ts`, and the text it changed (§5.4, D-70, SP-19, `using.md`), against design review 085. Read only, apart from the two edit-only findings below, done right away; two throwaway tests, deleted. Baseline: `npm run check:spec` passes.

## What was checked

- **The refactor:** `recover`'s first half moved into `#openRecoveryWrap` unchanged: the version read, `RECOVERY_NOT_SET_UP` for an absent wrap, `WRONG_CREDENTIAL` for an unreadable one or a phrase that doesn't open it, the stored recovery key compared and a mismatch reported (D-56), the derived keys wiped in `finally`. `recover` still wipes the opened key if registration or `#open` fails (review 057 E).
- **No record written (D-70):** `unlockWithPhrase` is `#openRecoveryWrap` then `#open`. `#open` writes only the device store's accepted account key version (`acceptVersion`), which D-70's Consequence states; `#requireVersion` and `readWrap` only read. Checked by the existing test (`writes` empty, no device in the local store).
- **The device's checks (SP-07, 085-D):** `currentVersion` refuses a version below the one the local store accepted (`TRUST_FAILURE`, `rollback`), and `#open` refuses a stale one (`STALE_VERSION`) and lets a concurrent `lock()` win (review 071 E), the same path as every unlock. Tested for `rollback`; `STALE_VERSION` and the lock race through the shared `#open`.
- **The phrase:** a malformed phrase and another account's phrase are `WRONG_CREDENTIAL`, an old phrase after replacement too, an account without recovery `RECOVERY_NOT_SET_UP`. No OPRF evaluation is made (rule 7 untouched).
- **Opening a team offline:** `openSession` records the vault's anchor locally and calls `maintainBundles`, which may write (moving the floor, deleting older wraps). It catches `ConvoyError` and `StoreConflictError`, and `callPort` turns any other store error into `STORE_ERROR`: a refused write costs the upkeep only.

Not checked: the browser adapter's persisted stores with this method (the doconvoy reader uses fresh memory stores); timing of a wrong phrase against a right one (area 8 of the audit brief).

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Overclaim | Low | — | Text, done: the doc comment said "nothing written to the key store", but the local stores advance the accepted version (D-70 Consequence); now "nothing written to the record store", and `using.md`'s example says "no record written" | `src/account/vault.ts` (`unlockWithPhrase`), `docs/using.md` |
| B | Spec → code | Low | — | Test added, done: `using.md` says a store that refuses the vault's upkeep write is fine, but no test made the vault try one (the owner's own floor moves when she rotates, so the D-70 test wrote nothing). Reproduced with a member whose floor is behind after two rotations and a store whose `commit` throws: the write is tried, refused, and the session opens `ready`. Kept as a test | `test/security/recovery.test.ts` ("a member whose floor is behind…") |

Edit-only: A and B, both done. Nothing the action rule counts; no protocol change.
