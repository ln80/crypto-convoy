# Review 072: change, after plan 040 (refuse zeroed keys where they would be used)

Mode: `change`, in this session. Scope: plan 040 at `0ef5368` (`818cdf8`, `a4cc188`, `0ef5368`), against `362db15`.
- **Docs:** §12 (`vault.lock()`), SP-01's verification, `using.md`, `libsodium-map.md`, the `crypto-rules` guide, the `add-algorithm-suite` skill.
- **Code:**
  - `src/suites/cc1/index.ts` and `suite.ts` (`isZero`, and the checks in `aeadEncrypt`, `streamPush`, `sign`);
  - `src/blocks/live.ts`, `src/errors.ts` (`wipedKey`);
  - the five reader assertions (`member-custody.ts`, `unlock-methods.ts`, `recovery.ts` twice);
  - the five writer assertions (`account-key-wrap.ts`, `member-keys-wrap.ts`, `submission.ts`, `team-key-version.ts`, `transfer.ts`);
  - `vault.ts` (`#locks`, `#forget`, `#open`, `setup`, the three unlocks).

Read only, apart from one throwaway test (`zz-072-repro`), deleted.

## Checked

- **Baseline:** `check:spec` passes. Plan 040's notes report every check passing except `plain-data`'s timeout under load, as before the plan.
- **Spec → code:**
  - §12's `lock()` line matches `#open`: an unlock that began before a `lock()` throws "the vault is locked", and its caller wipes what it opened. That covers `unlock` (new try), `unlockWithPin`, `recover` and `setup`.
  - `#forget` keeps `lock()`'s old body. Only `lock()` counts, so a second unlock still replaces the account as before (review 069 A).
  - The suite checks run after the size checks, so a wrong size stays `MALFORMED_RECORD`. `sign` checks the seed half, which also covers a whole-zero key.
  - Decryption has no check, so the regression tests' "doesn't open under zeros" keeps its meaning (071 B).
  - `wipedKey` is a plain `Error`. Every catch that reads a failure as absent rethrows non-`ConvoyError`s, except `rekeyTeams`' bare catch (`recovery.ts:197`), which reports the team as failed: reported, not silent.
- **Where guarded values come from.** For each value a guard checks, I asked whether anything outside the library can make it zero (finding A):
  - **Account key:** comes from wraps that only a credential holder makes.
  - **Team key and previous key:** come from an owner's roster seal.
  - **Item keys:** decryption only.
  - **Submission content keys (A10):** decryption only, with part references under `keyedHash`, which isn't checked.
  - **Transfer bundles:** from a vault, or a forged transfer (TH-49).
  - **Member bundles:** from the account key holder.
  - **The local device key:** from the integration's `DeviceKeyStore`, and the library never wipes it.
- **Ripple:**
  - `using.md`'s `lock()` sentence matches.
  - The integration guide, `scope.md` and README say nothing about `lock()` timing.
  - SP-01's verification names the harness, and the traceability test passes.
- **Plan notes:**
  - **Deviations:** the assertions sit in the catch; there is a fifth reader; `sealItem` and the inbox secret get no assertion; `setup` honours the lock count. All are consistent with review 071's design.
  - **Kept sweeps:** the fixed-depth sweeps the plan meant to delete stay. That is sound: they check record contents.
  - **Runtime:** about 90 s, not the planned minute.
- **Not checked:** the learning course; doconvoy (047-A); the browser adapter in a real browser.

## Findings

### A. A zeroed local device key now fails every unlock on the device, instead of re-registering it

- **Kind:** spec → code (D-58), and a wrong premise in plan 040 ("every guarded value comes from inside the library"). **Severity:** low, availability.
- **Actors:** whoever writes the device's local storage: A9 in the vault's origin, A7, or a `DeviceKeyStore` bug. A deleted entry costs only a re-registration; a zeroed one now costs every unlock method.
- **Disposition:** fix (free, plus one small check).
- **Where:**
  - `openDeviceWrap` now calls `assertLive` on `device.deviceKey` (`src/account/unlock-methods.ts:72-74`). Each of these reaches it:
    - `unlock`, directly;
    - `unlockWithPin` and `recover`, through `#registration` and `#registered` (`src/account/vault.ts:774-789`).
  - A rotation wraps the account key for the local device (`src/account/rotation.ts:52-53`), and `aeadEncrypt`'s check refuses the zero key.
  - D-58: a local value that can't be read, or doesn't open, "is no registration: a new device registers".
- **Evidence:** reproduced (`zz-072-repro`). With the local device key replaced by 32 zero bytes:
  - `unlock`, `unlockWithPin` and `recover` all throw the wiped-key error;
  - before plan 040, `unlock` gave `DEVICE_NOT_REGISTERED` and the other two registered a new device;
  - the library never wipes a `LocalDevice` key (`grep deviceKey src`), so no race can zero it: the assertion protects nothing.
- **Fix:**
  - remove the assertion from `openDeviceWrap`, so a zeroed device key is no registration again (free);
  - in `rotateAccount`, treat a local device whose key is all zeros as no device: `if (device && !suite.isZero(device.deviceKey))` (small). A later PIN unlock registers again.
  - **Test:** a planted zero device key re-registers through `unlockWithPin` and is `DEVICE_NOT_REGISTERED` through `unlock`, as for a garbage one.

### B. `using.md` names unlocks only; `setup()` locked meanwhile throws too

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text.
- **Where:** `docs/using.md` (the `lock()` sentence) and §12's `vault.lock()` line say "an unlock still running". `setup()` behaves the same way: it throws, and the account it created stays, unlocked by the PIN (`vault.ts:241-247`).
- **Fix:** "an unlock or `setup()` still running".

### C. A zero secret from a key holder surfaces as the wiped-key error

- **Kind:** missing threat, availability. **Severity:** low. **Disposition:** accept and document.
- **Actors:** A6 (a zero team key sealed in a roster), A2 with A9 (a forged transfer, TH-49), the account key holder (a zero secret in a member keys wrap). Each already holds the enclosing key and can deny service in other ways.
- **Effect:** members' writes to that team, or the receiving context's signatures, throw "a key was used after it was wiped". `using.md` calls that a library bug. Before plan 040, the same writes sealed records under the zero key, which the server could open: the guard turns a confidentiality loss into availability.
- **Text:** `using.md`'s sentence adds that a zero key from a record an owner, or a forged transfer, supplied is refused the same way. The residual goes to the ledger.

## Edit-only

- A (a deletion and one check, with its test), B, and C's sentence: do them now, before review 073. They don't count toward the freeze.

## Stop rule

Nothing the action rule says to fix beyond availability: A is availability, B and C are text and an acceptance. Clean since 069: 070, 071, 072. Next: A to C, then review 073 (`adversarial`). If it is clean, the protocol is a freeze candidate.
