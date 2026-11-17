# Review 055: adversarial, sixteenth round (after plan 031)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `147a1be`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (826). Reviews 053 (`change`) and 054 (`residuals`) were clean, so a clean `adversarial` review here would make the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. the newest rules: bound invites, the owner's own keys in every rotation, consecutive keys versions, the empty `FINAL`;
  2. recovery and re-keys (§5.2, §5.6, §5.8 to §5.11, §6.8);
  3. chain loading, §6.2's older records, and receiving contexts (§3.8).

  Each deleted its throwaway tests (`zz-055-*.test.ts`); none remains.
- **Found sound:**
  - bound and unbound tickets can't be replayed across teams, accounts, versions or keys, and an unbound signature can't pass as a bound one;
  - D-47's guard sits on the one path every rotation takes;
  - the consecutive history is consistent across chain verification, the overview, approvals and numbering;
  - both stream readers refuse the empty `FINAL`;
  - every credential check in `confirmRecoveryPhrase`, `secureAccount`, `rotate`, `changePin` and `recover` comes before the first write;
  - `verifyChain` and §6.2's `extendChain` refuse gaps, duplicates, reordering and other teams' records, and anchors only move forward.
- **Not checked:**
  - the browser adapter's anchor store across contexts;
  - `transfer.ts` ordering checks;
  - `versionOp`'s owner-key replacement in detail;
  - the fuzz project, and a real server's list ordering.

## Findings

### A. The server can veto the floor's move at an export, and the receiving context then accepts a rollback below what its own vault verified

- **Kind:** forgeable input. **Severity:** medium (one actor, A2; a receiving context writes under an older team key, which a member removed above it holds). **Actors:** A2 alone for the rollback; A4 for the gain. **Disposition:** fix (small).
- **Where:**
  - `exportBundles` verifies the chain and records the vault's anchor at the tip (`src/account/member-custody.ts:249`). `maintainBundles` then tries to replace the newest wrap with the tip as its floor.
  - A refused write is swallowed (`:317-319`), and the transfer is sealed with each bundle's **old** floor (`:251-261`).
  - The receiving context has no other root (`src/team/receiver.ts:91`, `src/team/load.ts:27`).
- **Evidence:** reproduced by the reviewer.
  1. alice rotates bob in and carol out (v3).
  2. bob's store refuses the wrap `replace`.
  3. `exportTeamKeys` succeeds with the vault's anchor at v3.
  4. The server then serves the chain cut at v2.
  5. The receiver is `ready` at version 2, and carol holds its key.
- **Why not accepted:** TH-05 accepts a device that never saw the newer state; this vault saw it and holds it as its anchor. SP-07 says the vault moves the floor at an export, but the server can veto that write unseen.
- **Fix:** the transfer carries the tip the vault verified at this export as every entry's floor, whether or not the wrap's replace was written (§3.8 step 2, §5.8). The receiver then starts where the vault stands. Delta: one value; no state. Class: small.

### B. A phrase used once moves an account's recovery authority to the thief's key, and securing with a new phrase doesn't take it back

- **Kind:** wrong claim, combined attack. **Severity:** medium (two actors once, A8 with A11 or A2; after that, A11 or A2 alone proves re-keys with no phrase, and the user's re-keys read unproven in those teams). **Disposition:** decision needed.
- **Where:**
  - A proven re-key's new record carries any `recoveryPublicKey`: the proof is checked only against the held keys' recovery key (§4.2, `src/team/membership.ts:106-109`).
  - So the thief's first proven re-key installs the thief's recovery key, and `reconcile` approves it.
  - From then on, the user's re-keys, signed by the old or the new phrase, don't verify against the held key and need a human. The thief's do verify, with no phrase.
- **Evidence:** reproduced by the reviewer.
  1. The thief's v2 carries its own recovery key, signed with the leaked phrase, and is approved.
  2. bob's `secureAccount({ phrase, newPhrase, newPin })` re-keys unproven, and `rekey({ phrase: new, oldPhrase: old })` stays unproven.
  3. A v4 signed with the thief's key alone is approved by `reconcile`.
- **Overclaims:**
  - TH-41's residual says "securing with a new phrase ends it (D-45)", and TH-11 and D-45 present the new phrase as what revokes a leaked one. In teams where the thief won one round, it revokes nothing.
  - TH-37 and TH-47 assume a session alone can't make a proven re-key.
- **Options:**
  1. **A re-key that changes the recovery key is never approved automatically.** `reconcile` approves only proven re-keys that keep the held keys' `recoveryPublicKey`; one that changes it is `rekey-unproven` (a human approves). Small: one comparison. Cost: replacing the phrase (D-41, D-45) needs an owner's approval in every team, as a new phrase already does after a leak. The thief's one proven re-key then needs a human too, so a phrase leak never moves the recovery key on its own.
  2. **Accept and document.** TH-41, TH-11 and D-45 say a thief who wins one round keeps proving until an owner approves the user's keys by hand, and the vault warns. No code.
- **Recommendation:** option 1. It is one rule, it stops a leaked phrase from becoming a lasting root, and a phrase replacement is rare enough that one approval per team is acceptable.

### C. `secureAccount` carries bundles for a team an account-key holder planted

- **Kind:** combined attack. **Severity:** low (A7 or A9 with A11, before the user secures the account; the user stays in the attacker's own team, reported as re-keyed, and is exposed to content it injects). **Disposition:** accept and document (TH-20).
- **Where:** `rotateAccount` re-wraps every wrap that opens (`src/account/rotation.ts:31-38`), and `rekeyTeam` re-keys a team whose chain verifies from the planted floor (`src/account/recovery.ts:156-167`). `teamIds` only adds failure reports for listed teams. Not reproduced.
- **Text:** TH-20 and the integration guide. After `secureAccount`, compare the teams it reports with the product's own list, and leave any team the product doesn't know (`leaveTeam`).

### D. Recovery guidance gaps

- **Kind:** missing duty. **Severity:** low (availability: re-keys left unproven). **Disposition:** correct the text.
- The `rekey-needed` warning's comment says "re-key each with the phrase", without naming `oldPhrase`. After a phrase replacement, following it gives an unproven re-key. Fix: the comment and the integration guide say `rekey(teamId, { phrase: current, oldPhrase: previous })` when the user still has the previous phrase.
- If `rotateAccount` commits and `setAccountKeyVersion` then throws, `secureAccount` throws before the vault takes the new key, and the pending phrase is lost. Text: the integration guide says to unlock again and retry with `rekey(…, { phrase, oldPhrase })`.

### E. Consistency between the overview and the vault (A2, availability)

- **Kind:** spec → code. **Severity:** low. **Disposition:** fix where small, else accept.
- **`foreign-member-keys` that never clears:** `teamsWithForeignKeys` counts a junk version above the consecutive history (`src/account/recovery.ts:213-219`), while numbering ignores it. A `rekey` then doesn't clear the warning, whose advice is `secureAccount`. Fix (small): count the consecutive history there too.
- **Duplicates read differently:** a second, self-signed `member-keys` record for one version makes an owner's overview fail (`key_mismatch`, D-55), while a member's `verifyChain` takes the first match (`src/team/chain.ts:79`). Availability either way: accepted, with a sentence in §4.2.
- **Removal hides later versions:** removing one published `member-keys` record now hides every later version of that account (the consecutive history). §11 and the integration guide already forbid deleting shared records; §4.2 says so.
- **The leave check (`currentOwners`):** it verifies from the vault's roots, so a server can cut the chain below the version that made an account an owner, and `LAST_OWNER` passes. Availability, within TH-05.

### F. An owner's anchor discards a newer vault anchor

- **Kind:** noted. **Severity:** none. **Disposition:** already accepted (D-54, TH-04, review 013 C).

## Stop rule

A is a fix the action rule requires, and B needs a decision: no freeze candidate.
