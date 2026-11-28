# Review 075: change, after plan 041 (review 073's fixes)

Mode: `change`, in this session. Scope: plan 041 at `150792a` (`09e062f` to `150792a`), against `d83c8d0`.
- **Docs:** §5.7, §5.11, SP-09 and SP-26 Limits and SP-09's verification, TH-38, the integration guide, `using.md`.
- **Code:**
  - `src/account/rotation.ts` (`credentialSnapshot`, `rotateAccount`, `stored`);
  - `src/account/vault.ts` (`rotate`, `secureAccount`);
  - `src/content/opened.ts`, `items.ts`, `inbox.ts` (the two-step opener), `link-client.ts`;
  - `src/team/session.ts` (`#fetchItem`), `src/account/recovery.ts` (comment).

Read only.

## Checked

- **Baseline:** `check:spec` passes. Plan 041's notes report `npm test` (902), fuzz, browser, build and package passing.
- **Spec → code:**
  - **§5.7 step 1:** `rotate` and `secureAccount` take the snapshot before anything else, before `typedPhrase` and `#refuseCurrentPin` in `secureAccount` (074 B).
  - **§5.7 step 4:** the PIN wrap (one evaluation) and the recovery wrap are built before the re-read, so no evaluation is spent after a difference (074 A).
  - **§5.7 step 5:** the re-read, the one listing that the build uses (074 D), the local device and the switch follow one another with no other work. On a difference, the new key is wiped and nothing is written.
  - **§5.7 step 6:** `stored()` checks the version and opens the a + 1 recovery wrap under the new key against the key the batch wrote. Another device's switch to a + 1, or a wrap that doesn't parse, rethrows `STORE_ERROR`. `STALE_VERSION` (a refusal) passes through unchanged.
  - **073-A:** `part()` gets its opener before the first await. The copy is wiped in `finally`, and a closed item still throws at `#entry` before any copy. Submissions copy the content key the same way.
  - **073-G1:** the four checks run before any store call (`caller-ids.test.ts`).
- **Ripple:**
  - SP-09's new Limit and SP-26's match §5.7 step 7.
  - TH-38's attack text names the three roots below a removal (073 D, E, F).
  - The integration guide's four sentences are where plan 041 says.
  - `using.md` names `STALE_VERSION` and `WRONG_CREDENTIAL` for rotations.
  - The ledger's residuals hold 073 C and 073 D.
- **Tests guard the fixes:** six mutations, each caught (plan 041's notes).
- **Not checked:** the learning course; doconvoy (047-A).

## Findings

### A. §9's `STALE_VERSION` row says nothing of rotations

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text.
- **Where:** `docs/protocol.md` §9: "A write used a version that is no longer current. Retry: after reloading team state". A rotation now also throws it when the PIN or recovery wrap changed while it ran (§5.7 step 5), and the retry there is to run the rotation again.
- **Fix:** add "or a credential changed during an account rotation (§5.7)", and "after reloading team state, or by running the rotation again".

### B. `scope.md`'s list of what a malicious server can still do omits 073 C

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text.
- **Where:** `docs/scope.md`, "What a malicious server can still do". A server that delays a rotation's switch archives a credential change, or a new team's wrap, that another device of the account made meanwhile (SP-09, SP-26 Limits). It needs that concurrent change, but its effect is on credentials, which the list exists for.
- **Fix:** one bullet, "Undo a change made during a rotation": what it needs, its effect, and the integration guide's advice.

### C. A PIN wrap upgraded by another device's unlock stops a rotation

- **Kind:** spec → code (availability), overclaim. **Severity:** low. **Disposition:** accept, and correct the text.
- **Where:** `unlockWithPin` replaces an outdated PIN wrap (`src/account/vault.ts`, the upgrade after the registration). That is a different PIN wrap at version a, so a rotation running meanwhile is `STALE_VERSION` (§5.7 step 5).
  - It happens only when the settings raise the Argon2 cost or move the OPRF write key id, and the retry succeeds.
  - `using.md` says "when the PIN or the phrase changed on another device".
- **Evidence:** read, from the code.
- **Fix:** `using.md` and §5.7 step 5.1 say "changed or upgraded".

### D. A rotation whose switch fails, and isn't adopted, leaves its new account key unwiped

- **Kind:** hardening. **Severity:** low.
- **Disposition:** fix (small); it doesn't count toward the freeze.
- **Where:** `rotateAccount`'s `catch` rethrows without wiping `next.key` (`src/account/rotation.ts`). Before plan 041, no failure path wiped it either; plan 041 added the wipe on the credential difference only.
- **Fix:** wipe `next.key` before rethrowing. The bundles' plaintexts are already wiped as they are re-wrapped.

## Edit-only

A, B and C's text, and D's one line: do them now, before the `adversarial` review. None counts toward the freeze.

## Stop rule

Nothing the action rule says to fix beyond availability: A and B are text, C is availability and text, D is hardening. Clean since 073: 074, 075. Next: A to D, then an `adversarial` review. If it is clean, the protocol is a freeze candidate.
