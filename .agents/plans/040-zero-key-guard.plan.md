# Plan 040: refuse zeroed keys where they would be used, and sweep every await

Status: executed (2026-11-28). Revised after [review 071](../reviews/071-design-zero-key-guard.md) (`design`); the user approved the revision.

## Context

Five fixes in a row came from one class of bug: a key wiped (zeroed in place) while an async call still used it, after which the call encrypted, wrapped or decrypted under an all-zero key and reported success. They were 063 B, 065 B, 067 B, 069 A and 069 B. Each fix copied the key at its own call site. Nothing stops the next one, so it would again be silent and high.

This plan closes the class instead of its next instance:

1. **An invariant:** a zeroed key or secret, reaching a place where it would produce a record or be read as "not mine", throws an error no catch swallows.
2. **A harness:** one table-driven test interrupts every public operation at every await. It replaces the reviewers' hand-run sweeps (reviews 063 to 069) and the fixed-depth sweeps in `server-view.test.ts`.

No finding requires this; it is hardening. Review 071 found no live path with the guard installed: plans 038 and 039's copies and holds close today's races. The plan's first draft guarded decryption too, which review 071 A showed is swallowed as "absent", and which made the regression tests vacuous (071 B). It also checked link values, which gains nothing (071 D), and used typed errors, which widen `MALFORMED_RECORD` (071 F). The revision drops those.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| `cc1`: `aeadEncrypt`, `streamPush` and `sign` throw on an all-zero key (`sign`: the seed half too) | Small | Three checks; an internal invariant, no protocol text | None |
| Callers that read a failed decryption as absent assert their key isn't zeroed (071 A) | Small | Four one-line assertions | None |
| Writers that seal a secret as plaintext assert it isn't zeroed (071 C) | Small | About five one-line assertions | None |
| An unlock opens the vault only if no `lock()` ran since it began (071 E) | Small | One ordering check, as plan 039's `#replace` | None |
| Await-interleaving harness | Free | Test code only; deletes the sweeps it subsumes | None |

- **Integrators:** no new port, method, duty or error code; no stored data to migrate. `using.md` states that `lock()` wins over an unlock in flight.
- **Users:** no new failure in normal use. Within a race, a call that could report success over broken records fails instead.
- **Reach:** none. `is_zero` over 32 or 64 bytes per check.
- **API:** not breaking. The error is a plain `Error`, like a closed session's.

## Design

- **The invariant's error.** One helper, `assertLive(...values)` in `src/blocks/`, throws `new Error("crypto-convoy: a key was used after it was wiped")` when any value is all zeros (`suite.isZero`, constant time, added to the `Suite` interface). No catch in `src/` swallows a non-`ConvoyError` (`member-custody.ts:37` and `unlock-methods.ts:55` rethrow it). Every guarded value comes from inside the library, so a zeroed one is a bug, not an input: §9 doesn't change (071 F).
- **Suite (encrypt side only).**
  - `aeadEncrypt` (key), `streamPush` (key), and `sign` (the 32-byte seed half and the whole 64 bytes, 071 C) call the check.
  - The decrypt side is not guarded: AEAD already fails under a wrong key, and the regression tests rely on that (071 B).
  - The `Suite` doc comment states the rule, and so does the `add-algorithm-suite` skill.
- **Callers that read a failure as absent (071 A).** Before the loop or the try, each asserts the key it holds:
  - `openedWraps` (`src/account/member-custody.ts:34`): the account key;
  - `openDeviceWrap` (`src/account/unlock-methods.ts:62`): the device key;
  - `storedRecoveryKey`, `accountTeams` and `teamBundles` (`src/account/recovery.ts:46`, 142, 238): the account key.

  Then a zeroed key throws instead of reading as "no wraps", "not registered" or "no team".
- **Writers of plaintext secrets (071 C).**
  - `createMemberKeysWrap` (the seed and the encryption secret);
  - `createTeamKeyVersion` (`previousKey`);
  - the item key wrap and the submission envelope (the content key);
  - the transfer's bundles;
  - the inbox secret key wrap.

  Each asserts its secret fields before sealing.
- **Unlock ordering (071 E).** `#open` takes a lock epoch read when the unlock began. If a `lock()` ran since, it wipes the account it opened and throws, as a locked vault's methods do.
- **The harness (`test/security/key-lifetime.test.ts`).**
  - **Table:** operations × interrupters.
    - Vault operations: `createTeam`, `joinTeam`, `openTeam`, `changePin`, `confirmRecoveryPhrase`, `rotate`, `secureAccount`, `rekey`, `leaveTeam`, `exportTeamKeys`, `revokeDevice`, `warnings`.
    - Session operations: `seal` (parts and a part stream), `createInbox`, `owner().rotate`, `createInvite`, `remove`, `reconcile`.
    - Opened items and submissions: `part`, `partStream`.
    - Submissions: `beginSubmission`, then `seal`.
    - Unlocks: `unlockWithPin`, `recover`, `unlock`.
    - Interrupters: `vault.lock()`, a second `unlockWithPin`, `session.close()`, `draft.discard()`.
  - **Depth:** run each operation once uninterrupted and count the ticks until it settles (n). Then sweep 0 to n + 1, stepping by 2 above a budget, so the file runs under about a minute.
  - **Assertions, per run:**
    - a spy on `cc1`'s key-taking methods sees no all-zero key in an operation that resolved;
    - every record it wrote opens under the real key;
    - none opens under zeros, checked through raw libsodium, not the suite (071 B);
    - a vault locked during the call, an unlock included, stays locked; a closed session stays closed;
    - an operation that rejected wrote nothing that opens under zeros.
  - **Folds in:** the depth sweeps of `server-view.test.ts` (067 B, and 069 A's two loops). The 069 B stream test stays, its forged stream built through raw libsodium in `test/support/forge.ts`.

## Steps

One commit each.

1. **Invariant.** `suite.isZero`, `assertLive`, the three suite checks, the caller and writer assertions, and the unlock ordering.
   - Unit tests: each guarded point throws the plain `Error` on zeros. A zeroed account key during `rotate`'s listing throws instead of committing (the reviewer's 071 A case, kept as a test).
   - Update the tests that forge under zeros through the library.
2. **Harness.** `key-lifetime.test.ts`; delete the sweeps it subsumes.
3. **Text.**
   - `using.md`: `lock()` wins over an unlock in flight; a call racing `lock()`, `close()` or `discard()` may throw, so treat it as cancelled.
   - `.agents/guides/crypto-rules.md`: the invariant.
   - SP-01's verification names the harness.
   - `npm run check:spec`.

## Tests

- Unit tests (step 1) and the harness (step 2); `npm test`, `npm run test:fuzz`, `npm run test:browser`, `npm run build`, `npm run test:package`.
- **Mutations, each restored, each caught:**
  1. remove the `aeadEncrypt` check and revert 067 B's per-call team key copy: the harness's spy and reopen checks fail;
  2. remove `openedWraps`' assertion and revert 069 A's `#hold`: the rotation test commits with no wraps, and fails;
  3. remove the seed-half check in `sign`: its unit test fails;
  4. remove the unlock epoch check: the harness's "stays locked" check fails.

## Reviews

- **Design review:** [071](../reviews/071-design-zero-key-guard.md). The revision follows its revised design. `docs/protocol.md` no longer changes, so no second `design` review is needed.
- **Change review:** review 072, after execution.
- **Then** review 073 (`adversarial`), with lenses on roots and floors in the code (audit brief area 4), races between devices (area 6), and parsers and the validation order (area 2), plus the team and account sides.
- **Freeze count:** clean since 069: 070, 071. A clean 072 and a clean 073 make the protocol a freeze candidate.

## Execution notes

- **Step 1** (`818cdf8`):
  - `wipedKey()` in `src/errors.ts`, `assertLive` in `src/blocks/live.ts`, `Suite.isZero`;
  - the three suite checks, the libsodium map's `is_zero` row;
  - `test/support/forge.ts`'s `unguardedSuite` for tests that forge under zeros (069 B's stream).
- **Deviations in step 1:**
  - **Caller assertions sit inside the catch**, not before the try. A wiped key is checked only when a decryption failed, so a success costs nothing, and a wipe at any point before the failure is caught.
  - **`confirmRecoveryPhrase`'s stored-key read** (`recovery.ts`) got one too: a fifth caller, the same shape.
  - **`accountTeams` and `teamBundles`** go through `openedWraps`, so they needed none of their own.
  - **Item key writer:** no assertion in `sealItem`. The item key is the manifest's encryption key first, so `aeadEncrypt`'s check covers it.
  - **Inbox secret key:** no assertion either. It is drawn inside the call and can't be wiped.
  - **`setup()` honours the lock count too**, and wipes its key when locked meanwhile; the account exists, and the PIN unlocks it.
- **Step 2** (`a4cc188`): `test/security/key-lifetime.test.ts`, 15 tests.
  - **The spy records two lists:** keys tried (any zero key passed) and keys used (a primitive returned with one). `used` must be empty in every run, and `tried` in every run that resolved.
  - **The wiped-key error counts as a failure of the harness**, not an expected one: it means a call lost its key.
- **Deviations in step 2:**
  - **Fixed-depth sweeps kept.** The sweeps of `server-view.test.ts` (067 B, 069 A) stay: they check record contents, which the generic matrix doesn't. So the harness adds test code and deletes none.
  - **`remove` left out.** It is a rotation, covered by `owner().rotate`.
  - **Runtime: about 90 s**, not a minute: Argon2 in `changePin`, `confirmRecoveryPhrase`, the unlocks and `revokeDevice`'s second device. Every depth is still swept (no stepping was needed: every operation settles in under 80 microtasks).
- **Mutations, each restored, each caught:**
  1. 069 A's hold reverted, guard in place: the harness fails (`rotate`, `changePin` and `createTeam` throw the wiped-key error);
  2. the hold reverted and `aeadEncrypt`'s check removed: `createTeam / lock() at depth 6: a primitive ran on a wiped key`;
  3. `openedWraps`' assertion removed: the unit rotation test fails;
  4. 3 with the hold reverted: the harness's `rotate` sweep fails;
  5. the unlock lock-count check removed: the harness's unlock sweeps fail;
  6. `sign`'s seed-half check removed: its unit test fails.

  A first mutation script left two runs unrestored (zsh doesn't split a quoted file list); every file was restored and those two runs were repeated alone.
- **Step 3:**
  - `using.md`;
  - §12's `vault.lock()` line: one clause, the API text that already described `lock()`, not a protocol rule;
  - the `crypto-rules` guide, the `add-algorithm-suite` skill, SP-01's verification.
- **Checks:**
  - `check:spec`, typecheck, `test:fuzz` (29), `test:browser` (12), `build` and `test:package` pass;
  - `npm test` passes 887 of 888: `test/unit/plain-data.test.ts` timed out under load (5 s), as at the baseline before this plan; it passes alone in 1.8 s.
- **Change review:** 072, next.
