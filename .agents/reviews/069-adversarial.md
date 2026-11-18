# Review 069: adversarial, twenty-third round (after plan 038)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `9ee7e76`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (854). Review 068 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. a team's whole life under each pair of actors the skill lists, with plans 033 to 038's rules;
  2. the account side: PIN and OPRF, recovery, devices, rotation, `secureAccount`, custody, transfers, `LocalKeyStore`, status and warnings, `leaveTeam`;
  3. the content layer, and every key's lifetime across awaits (a microtask sweep per call).

  Each deleted its throwaway tests (`zz-069a-*`, `zz-069b-*`, `zz-069c-*`); this session's `zz-069-repro` is deleted too; none remains.
- **Found sound:**
  - the team side: own approvals (newest held, proven, re-checked at build time); keys below a held version refused to version 1; catch-up before rotations, invites and anchors; the post-write checks; team key copies (067 B holds); the accepted residuals' premises (TH-13, D-65, TH-28, TH-38, TH-17, TH-20) still hold;
  - the account side: credential checks (SP-25), `typedPhrase` (D-56), `#refuseCurrentPin`'s skips, the PIN wrap's AD, device versions only advancing, wrap layouts, duplicate wraps refused, transfers, the browser adapter's AD and locks, no internals exported;
  - content: draft seals, discards and streams (063 B, 065 B hold), part refs, item and submission bindings, links.
- **Not checked:** the formal models; the browser adapter in a real browser; OPRF internals; timing and side channels.

## Findings

### A. `lock()`, or a second unlock, while a vault call awaits wipes the account key it still uses

- **Kind:** spec → code. **Severity:** high (the server reads a member's private keys, and an owner's signing key; every call reports success). **Disposition:** fix (small).
- **Where:** `lock()` wipes `#account.key` in place (`src/account/vault.ts:172-175`); `#open()` calls `lock()` on every unlock (`vault.ts:690-694`). Every vault method takes `this.#requireAccount()` and uses `account.key` after awaits; the suite's AEAD takes an all-zero key.
- **Actors:** the integration's timing (an auto-lock, a second `unlockWithPin` while a call runs); the server widens the window by delaying a response. Then A2 alone reads what was wrapped.
- **Effects:**
  - `createTeam`, `joinTeam`, `openTeam` (its wrap replace in `maintainBundles`, `src/account/member-custody.ts:303-304`): member keys wrapped under zeros; through `openTeam`, the live wrap is replaced, and the account loses the team as well.
  - `changePin`: the new PIN wrap stores the zero key as the account key.
  - `rotate`, `secureAccount`: no wrap opens under the zeroed key, so the rotation commits with no member keys wraps (D-58 reads them as absent); then `this.lock(); this.#account = account` unlocks the vault the user locked.
- **Evidence:** reproduced here (`createTeam`, a sweep: at one depth `ok`, its wrap opens under zeros) and by reviewer 3 for `createTeam`, `joinTeam`, `openTeam`, `changePin` and `rotate`, and with no `lock()` at all, a second `unlockWithPin` during `createTeam`.
- **Fix:** as for team keys (067 B): each vault call holds its own copy of the account key, wiped when it ends; `lock()` and an unlock wipe only the vault's; a call that changes the vault's account (`rotate`, `secureAccount`, `recover`) sets it only if the vault wasn't locked meanwhile. Delta: none in the protocol. Class: small. Product cost: none.

### B. A `partStream` started before `close()` decrypts under the wiped key: the server alone feeds it chosen chunks

- **Kind:** spec → code. **Severity:** medium-low (A2 alone, no key: every chunk but the last is yielded as authenticated, then `DECRYPTION_FAILED`; the integration closed while a fetch was pending, a normal "navigate away"). **Disposition:** fix (small).
- **Where:** `partStream` (`src/content/opened.ts:57-67`) checks `#closed`, awaits the source, and the stream reads the key on the first chunk (`src/blocks/stream.ts:165-170`), after `close()` zeroed it. A2 encrypts its stream under zeros with the public label and context. The same for `OpenedSubmission`.
- **Evidence:** reproduced by reviewer 3 (4 MiB of chosen bytes yielded, then `DECRYPTION_FAILED`). SP-18's Limit names a link holder or a submitter, not the server alone.
- **Fix:** `partStream` takes its own copy of the key before its first await, wiped when the stream ends; a read already started then completes (`using.md`). Class: small. Product cost: none.

### C. Small fixes and text

- **Kind:** spec → code (availability), overclaim. **Severity:** low. **Disposition:** fix where small, else correct the text.
1. **A closed `TeamSession` comes back** (an integration keeping the object): `close()` wipes the team key cache only; a catch-up refills it, and `createInvite` needs no team key (`src/team/session.ts:340-343`, `src/team/owner.ts:78-93`). Reproduced by reviewer 1 (`createInvite`, a seal, a rotation after `close()`). Fix: `close()` marks the session closed, every later call throws (as a locked vault's methods do), and `using.md` says so.
2. **`leaveTeam` with every wrap hidden** (A2 alone) reports success, deletes nothing, and deletes the device's anchors (`vault.ts:647-658`). Reproduced by reviewers 1 and 2. Fix: no bundle that opens → `NOT_GRANTED`, before anything is deleted.
3. **An account-key wrap with an unknown `v` or `suite`** (A11 alone) makes `status()`, `warnings()` and the methods reading it throw `UNSUPPORTED_VERSION` (`src/account/unlock-methods.ts:55`); on this device's own wrap, every unlock method on the device. D-58 keeps readers-first for unknown versions; its "costs that method only" is wrong for this. Accepted, availability: D-58 and TH-46 name it, §9's `UNSUPPORTED_VERSION` row says an account wrap may be a session's write (support restore; a device clears its local state).
4. **A deleted recovery wrap ignores `currentPhrase`** in `confirmRecoveryPhrase` (A11 alone; `vault.ts:218-226`): the re-keys are unproven. SP-23's Limit covers the PIN path only. The integration guide: re-key each team afterwards with `rekey(teamId, { phrase: new, oldPhrase: old })`.
5. **A vault unlocked at a retired version** reports `recovery-not-set-up` and `pin-not-set-up` (`vault.ts:494-523`): `using.md` says that when `status().deviceRegistered` turns `false` in an open vault, the account was rotated elsewhere: lock and unlock again.

## Stop rule

A and B are fixes the action rule requires: no freeze candidate. C is availability and text: done before the first release, not counted. Clean since 067: 068 only, and this review resets it.
