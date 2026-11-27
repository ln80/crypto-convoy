# Review 071: design, plan 040 (refuse all-zero secrets, sweep every await)

Mode: `design`, with one fresh-context reviewer. Scope: [plan 040](../plans/040-zero-key-guard.plan.md) as drafted, against `docs/`, `src/` and `test/` at `362db15`. Read only; no spec or code edited.

## Checked

- **Baseline.** `check:spec` passes. `npm test` passes 857 of 858: `test/unit/plain-data.test.ts` timed out under load (5.6 s) and passes alone.
- **Fresh-context reviewer:** given the proposal, `docs/`, `src/` and `test/` only. It installed the proposed guard on every listed `cc1` method with `vi.spyOn` in a throwaway test (`zz-071-zero-key`), ran its checks, and deleted it. None remains.
- **This session:** the catch sites that treat a failed decryption as "absent", and `#open`'s ordering against `lock()`.
- **What the proposal adds:**
  - no new input from outside, apart from zero link values, which are already refused or already fail;
  - no state, fallback or public API;
  - a new error meaning: `MALFORMED_RECORD` for a race, and `DECRYPTION_FAILED` for a wiped key.
- **Found sound:**
  - `vi.spyOn` works on `cc1`: it is a plain, unfrozen object, `suiteFor` returns it, and `downgrade.test.ts:38` already spies on it;
  - libsodium copies a stream's key into its state at init, so one check at `streamPush` and `streamPull` suffices;
  - no vector or legitimate writer produces an all-zero secret.
- **Race sweeps with the guard installed:**
  - `close()` during `seal`, `createInbox`, a link share, `rotate` and `createInvite`, at depths 0 to 40;
  - `lock()` during `createTeam`, `secureAccount` and `warnings`;
  - result: no guarded method saw an all-zero key. Plans 038 and 039's copies and holds close today's races. The guard is a backstop for regressions, as the plan says.
- **Not checked:**
  - the guard across the whole `npm test` run;
  - the browser key store's device-key buffers;
  - every await of every public operation (representative ones only).

## Findings

All findings are about the proposal, not the protocol: none is an attack on the current code.

### A. The decrypt-side guard's error is swallowed as "absent": a wiped account key still gives a silent wrong result

- **Kind:** overclaim (the plan). **Severity:** medium: the plan's central claim, that a future race becomes availability-only, isn't delivered. **Disposition:** change the design.
- **Where:**
  - `openedWraps` skips a wrap that throws any `ConvoyError` (`src/account/member-custody.ts:34-38`);
  - `openDeviceWrap` reads `DECRYPTION_FAILED` as "not registered" (`src/account/unlock-methods.ts:62-71`);
  - `storedRecoveryKey`, `accountTeams` and `teamBundles` read a failure as unreadable or absent (`src/account/recovery.ts:46-51`, 142, 238-245);
  - `maintainBundles` swallows too, safely: nothing is written (`member-custody.ts:322-325`).
- **Evidence:** reproduced by the reviewer, with the guard installed and the account key zeroed during the `member-keys-wrap` listing:
  - `vault.rotate()` resolves with no member keys wraps at version 2: every team is dropped, silently;
  - `openTeam` resolves `not-joined`;
  - `warnings()` names no team;
  - `leaveTeam` gives `NOT_GRANTED`.
- **Design change:**
  1. Drop the guard on `aeadDecrypt`, `streamPull` and `sealOpen`: AEAD already fails under a wrong key. A suite-level check can't tell "the key I hold was wiped" from "this wrap isn't mine".
  2. Check at the callers instead. Each place that reads a failed decryption as absent first asserts that the key it holds isn't zeroed; a zeroed key throws an error no catch swallows (see F). There are four sites, one line each. Class: small.

### B. A decrypt-side guard makes the "doesn't open under zeros" regression tests vacuous, and the streamPush guard breaks a forging test

- **Kind:** test guard. **Severity:** medium: the regression tests for 067 B and 069 A would prove nothing. **Disposition:** change the design (A's first point removes it); update one test.
- **Where:**
  - `test/security/server-view.test.ts:133-139` (`openItemKey(item, zeros)` and `openInboxKey(record, zeros)` expected to throw) and 158-170 (`opensUnderZeros`) all go through `cc1.aeadDecrypt`;
  - `server-view.test.ts:211` forges a stream with `encryptItemPartStream(cc1, new Uint8Array(32), …)`.
- **Evidence:** reproduced by the reviewer: a wrap forged under zeros opens under zeros without the guard, and not with it.
- **Fix:** with the decrypt guards dropped, those checks keep their meaning. The forging test builds its stream through raw libsodium (`test/support/forge.ts`). The harness checks "not under zeros" the same way.

### C. Plaintext secrets and half-wiped signing keys escape a guard on key arguments

- **Kind:** overclaim (the plan). **Severity:** low: no live path; the current code copies these values (`session.ts:289`, `owner.ts:378`). **Disposition:** small additions.
- **Where:**
  - **Secrets carried as plaintext:** a wiped secret sent as plaintext under a good key is sealed and reported as success, and it destroys member keys or history for good. Examples:
    - the signing seed and encryption secret in `createMemberKeysWrap` (`src/records/member-keys-wrap.ts:75-81`) and `maintainBundles`' replace (`member-custody.ts:303`);
    - `previousKey` in `createTeamKeyVersion` (`src/team/rotation.ts:63-64`);
    - transfer bundles (`src/records/transfer.ts:50-53`);
    - item keys and content keys.
  - **Half wipes:** an Ed25519 secret key is seed ‖ public key, and `member-custody.ts:263` and 303 pass `secretKey.subarray(0, 32)` as the seed. A future wipe of that view zeroes half the key. `is_zero` over 64 bytes misses it: the reviewer's throwaway test showed `sign` succeeding with a signature that doesn't verify, which would leave a rotation `unverified` for everyone.
- **Fix:**
  - the writers of those records assert each secret field isn't zeroed (the same assertion as A, one line per writer);
  - `sign` checks the seed half.
  - Class: small.

### D. The link-value checks gain nothing

- **Kind:** simplification. **Severity:** none. **Disposition:** drop plan 040's item 2.
- **Evidence:**
  - an all-zero inbox key is already refused as low-order (`test/security/inbox.test.ts:84-87`);
  - a zero invite seed can't carry an owner's ticket, so `joinTeam` already refuses it (`bad_signature`);
  - an item link key of zeros only fails to decrypt;
  - `decodeLinkKey` is shared by item keys, inbox keys, transfer requests and `takeLinkKey` (`src/content/inbox.ts:52`, `src/browser/take-link-key.ts:25`), so the rule would land on all of them.

### E. `lock()` during an unlock in flight leaves the vault unlocked

- **Kind:** spec → code. **Severity:** low: integration timing, such as an auto-lock while the user unlocks; the integration believes the vault locked. **Disposition:** small fix, the same pattern as plan 039's `#replace`.
- **Where:** `#open` calls `lock()` and then sets `#account` (`src/account/vault.ts:779-783`). An `unlockWithPin`, `recover` or `unlock` that resolves after a `lock()` called during it leaves the vault open.
- **Evidence:** read, from the code, and flagged by the reviewer as an exception the harness's "stays locked" check would hit.
- **Fix:** an unlock opens the vault only if no `lock()` ran since it started; otherwise it wipes what it opened and throws as a locked vault's methods do. `using.md` says so.

### F. Typed errors for a race widen `MALFORMED_RECORD` and can surface as `WRONG_CREDENTIAL`

- **Kind:** wrong claim (the plan's error choice). **Severity:** low. **Disposition:** change the design.
- **Where:**
  - §9 defines `MALFORMED_RECORD` as a wrong shape or an invalid argument, not retryable. A race is transient.
  - Through `openAccountKeyWrap` (`src/records/account-key-wrap.ts:121-126`), a refusal on the PIN or phrase path would become `WRONG_CREDENTIAL`, telling the user to retry their PIN and spending an OPRF evaluation. Not live today: the PIN key is local to the call.
- **Fix:** the guard and the caller assertions throw a plain `Error`, the kind a closed session's methods throw. No catch in `src/` swallows a non-`ConvoyError` (`member-custody.ts:37` and `unlock-methods.ts:55` rethrow it). With the decrypt guards and the link checks dropped (A, D), the guarded values come only from inside the library: a zeroed one is a bug, and §9 doesn't change.

## Revised design (for plan 040)

1. **Guard, encrypt side only:** `aeadEncrypt` (key), `streamPush` (key), and `sign` (the seed half and the whole key) throw a plain `Error` for an all-zero key.
2. **Caller assertions:** the four sites that read a failed decryption as absent (A), and the writers that seal a secret as plaintext (C), assert the key or secret they hold isn't zeroed, with the same plain `Error`.
3. **`#open`** opens only if no `lock()` ran since the unlock began (E).
4. **Harness** as planned, its "not under zeros" checks and forging through raw libsodium (B).
5. **No link-value checks** (D).
6. **No protocol text:** the guard is an internal invariant, not a refusal of any valid or attacker-supplied input. It goes in the `crypto-rules` guide, the `Suite` doc comment and the `add-algorithm-suite` skill. `using.md` states E.
   - Since `docs/protocol.md` no longer changes, plan 040 needs no further `design` review. Its `change` review covers `using.md` and the code.

Delta: four caller assertions, about five writer assertions, three suite checks, and one ordering check. No state, fallback, error code, API or duty. Class: small.

## Stop rule

No finding the action rule says to fix in the protocol: every finding concerns the proposal, and the current code has no live path. The count stays as review 070 left it (clean since 069: 070, 071). After plan 040, its `change` review, then an `adversarial` review: if both are clean, the protocol is a freeze candidate.
