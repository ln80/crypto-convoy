# Review 073: adversarial, twenty-fourth round (after plan 040)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `6d390d9`. Read only; no text or code edited, apart from the forgeability table.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (890). Reviews 070, 071 and 072 were clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Lenses**, chosen from the [audit brief](audit-brief.md)'s least-checked areas instead of key lifetimes, which plan 040 now tests at every await:
  1. roots and rollback in the code: anchors, floors, the vault anchor, re-key and join roots, transfers (area 4);
  2. races between devices and contexts on one store. Its harness held chosen commits, and stored others while reporting them failed (area 6);
  3. parsers, canonical encoding, the §8 order and the content layer, with fast-check over base64url, every record envelope, and field-by-field mutation of `member-keys` and `team-key-version` (area 2).

  Each reviewer deleted its throwaway tests (`zz-073a-*`, `zz-073b-*`, `zz-073c-*`); none remains.
- **Found sound:**
  - Parsers, all one-actor attempts:
    - no string other than the canonical one decodes (base64url, link values);
    - `UNSUPPORTED_VERSION` comes before any shape check for all seven record types;
    - a mutated signed field is accepted only when it serializes back to the original;
    - list bounds apply before allocation;
    - every reader calls `end()`, and `open` refuses trailing bytes;
    - error messages are fixed strings;
    - labels are distinct per use.
  - Chain errors match the spec: `bad_signature` for an invite ticket, `rollback` and `chain_conflict`, older records (§6.2), transfer prefix and shape.
  - Two owners rotating one version: the loser reloads, re-plans and reports what the stored chain holds (§6.6, §6.9, D-64). The stored-hash check turns an acknowledged-but-different record into `unverified`.
  - No one-actor path writes a root, moves a floor down, or roots a device on a chain the account never verified, beyond the accepted risks.
- **Forgeability table:** a row added for the local device key (review 072 A).
- **Not checked:**
  - the formal models;
  - the browser adapter in a real browser, and Web Locks;
  - three-owner conflicts;
  - races between more than two contexts;
  - the OPRF and PIN key parsing;
  - side channels.

## Findings

One-actor findings first.

### A. A buffered `part()` read after `close()` decrypts under the wiped key

- **Kind:** spec → code (the key-lifetime rule plan 040 states: a call that awaits keeps its own copy). **Severity:** low.
- **Actors:** the writer of a part, alone: a member (A5), or for a submission anyone with the link (A10) or the server (A2, D-69). The reader's `close()` during the fetch is normal integration behaviour, not an error.
- **Disposition:** fix (small).
- **Where:** `Opened.part()` awaits the integration's source, then decrypts with the shared key (`src/content/opened.ts:41-54`); `close()` zeroes it meanwhile (`opened.ts:72-76`). Review 069 B gave `partStream` its own copy (`withKeyCopy`), but not `part()`. Decryption has no zero check, by design (review 071 A, B).
- **Evidence:** reproduced by reviewer 3. A part encrypted under the all-zero key, listed in an honest manifest:
  - normally, `part(0)` gives `DECRYPTION_FAILED`;
  - with `close()` inside the fetcher, it returns the planted plaintext.
- **What the attacker gains:** readers see different content for one part: the planted part opens only for a reader that closes during the fetch. The writer gains no content it couldn't write anyway. With a real part, a closed item gives `DECRYPTION_FAILED` instead of its closed error.
- **Why plan 040's harness missed it:** it accepted a rejected run that had tried a zero key. Only resolved runs had to be clean.
- **Fix:**
  - `part()` copies the key synchronously before its first await and wipes the copy when it ends, as `partStream` does;
  - the harness requires no zero key tried in any run, rejected ones included.
  - Product cost: none.

### B. A stored `secureAccount` (or `rotate`) reported failed leaves no team re-keyed, and the retry fails

- **Kind:** spec → code. **Severity:** medium.
- **Actors:** A2 alone, who answers the switch batch with an error after storing it. An honest lost response does the same. It matters because `secureAccount` runs after a compromise: the keys a thief copied stay the held ones.
- **Disposition:** fix (small).
- **Where:**
  - `rotateAccount` commits, then the vault adopts the new version (`src/account/rotation.ts:55-58`, `src/account/vault.ts:514-532`). An error from the commit throws before `#replace` and before any re-key (`vault.ts:518`).
  - Retrying in the same vault gives `RECOVERY_NOT_SET_UP`: the vault still holds the retired version. After a fresh unlock, only the new phrase opens the account.
- **Evidence:** reproduced by reviewer 2, with a store that kept the batch and threw `STORE_ERROR`: account at version 2, `memberKeysVersion` still 1 in every team, the retry refused.
  - The integration guide's "if it throws after rotating, unlock again and retry each team with `rekey`" covers this only if the user knows it rotated. Without `newPin`, version 2 opens only with this device and a phrase the user was told wasn't set.
- **Fix:** on a failed switch, re-read the current version. If it is the one written and the recovery wrap at it opens under the new key (the "find the record it built" rule, §6.6 step 6, review 059 A), adopt it and continue as on success; otherwise throw as now.
  - Delta: one re-read and one check. Class: small. Product cost: none.

### C. An account rotation silently undoes writes another device makes at the old version meanwhile

- **Kind:** missing threat, overclaim (SP-09, SP-26). **Severity:** medium: a replaced credential comes back, with no attacker.
- **Actors:** two honest devices or contexts of one account, with no attacker. That is a window: it closes when the rotation commits. A2 makes it reliable by delaying the commit.
- **Disposition:** a decision (below).
- **Where:**
  - `rotateAccount` lists the version-a wraps and reads the PIN, recovery and device state (`src/account/rotation.ts:26-53`). It commits much later, with only `set-account-key-version expected: a` as its precondition (line 55).
  - The server archives every live record at version a when the version switches (rule 7; `src/testing/memory-record-store.ts:239-249`).
  - So any write another device makes at version a between the listing and the switch is archived: `createTeam`, `joinTeam`, `rekey`, `confirmRecoveryPhrase`, `changePin`, `leaveTeam`, a floor replace. `secureAccount` has the same window. The other write reports success.
- **Effects**, reproduced by reviewer 2, eight tests, every one passing:
  1. A phrase replacement (`confirmRecoveryPhrase`) or a PIN change on the phone during the laptop's rotation is undone. At version 2 the old phrase or PIN opens the account and the new one is `WRONG_CREDENTIAL`.
     - This contradicts SP-09 ("the old PIN or phrase opens no record written after the change").
     - If the replacement answered a leak (A8), the thief's phrase is current again, on an honest server.
  2. A team created, joined or re-keyed on the phone during the rotation loses its wrap. The phone reads `not-joined`; a sole owner's team is lost.
     - SP-26's restore can't bring it back without undoing the rotation: the wrap is archived at a retired version, and `restoreVersion` archives every newer record.
  3. A proven re-key during the rotation is published while its only wrap is archived. Another owner's `reconcile` approves it, sealing the next version to keys nobody holds. `warnings()` then reports `foreign-member-keys`, a false theft alarm.
  4. `leaveTeam` is undone, and the team is re-wrapped.
  5. The floor goes back: a phone's floor raise at version a is re-wrapped from the older listing. The malicious-server form of this is already accepted (041-D); here it happens on an honest server.
- **Options:**
  1. **Recommended: re-read before the switch** (small).
     - Right before committing, `rotateAccount` lists the version-a wraps again and re-reads the PIN, recovery and device wraps.
     - If anything differs from the first reading, it starts over once with the new state (the single retry of D-64), then throws `STALE_VERSION`.
     - On an honest server this narrows the window to one round trip. The A2-timed form stays a two-actor residual, documented: SP-09 Limit, SP-26 Limit, and the integration guide ("don't run an account operation on another device while one rotates; after `rotate` or `secureAccount`, check the PIN, the phrase and the team list").
     - Delta: one listing, one comparison, one retry. No state, API or duty.
  2. **Costly: a compare-and-set on the account's private records** (a server contract rule).
     - The server keeps a revision per account, which every private write bumps, and the switch batch names the revision it read.
     - This closes the window for every server that follows the contract. It costs new server-side state, a server contract rule, and a new port field.
  3. **Accept and document only**, the text of option 1 without the re-read.

### D. After an owner's own removal of another owner, the account's floor stays below it until the vault opens the team again

- **Kind:** combined attack, wrong premise (049-B, TH-38's Limit). **Severity:** medium.
- **Actors:** A4, a removed owner who keeps the signing key, with A2. The integration makes no mistake.
- **Disposition:** accept with the premise corrected, and document.
- **Where:**
  - A rotation or owner change in a session advances only the local anchor (`src/team/owner.ts:386`, `session.ts` `advanceAnchor`).
  - The floor moves only when the vault opens or exports the team (`maintainBundles`, `src/account/member-custody.ts:229-234`, 254-258).
  - The accepted residual names "a client whose roots are all below the removal (a joiner with an older invite, a device served an older floor)". Here a new device of the remover is served the account's current floor, which lags behind the account's own verified write.
- **Evidence:** reproduced by reviewer 1:
  - after `setOwners(["alice","bob"])` then `setOwners(["alice"], { keep: [] })` at version 4: floor 1, local anchor 4, vault anchor 1;
  - a new alice device served a version 4′ signed by bob, `owners: [bob]`, reads `ready` with bob as owner, and writes the fork into the account's floor;
  - control: after the laptop re-opens the team, the same fork is `unverified`.
- **Why not fixed:** the session holds no account key (D-03), so it can't write the floor. A callback from session to vault would be a new channel into the vault, for a two-actor attack. Opening the team through the vault after an owner change raises the floor (`maintainBundles`).
- **Text:**
  - TH-38's Limit and the 049-B residual: "or a device served the account's floor, which stays below the account's own last rotation until its vault opens the team again";
  - the integration guide: after removing an owner, open the team through the vault (`openTeam`, or `exportTeamKeys` in a split layout) before adding a device;
  - the ledger residual is corrected.

### E. `rekey` and `joinTeam` leave the context's local anchor out of their roots

- **Kind:** spec → code (D-54 counts the local anchor as a root; §5.9 lists only the floor and the vault anchor). **Severity:** medium-low.
- **Actors:** the same pair as D.
- **Disposition:** fix (small).
- **Where:**
  - `rekeyTeam`'s roots are `[newest.floor, vault]` (`src/account/recovery.ts:167-168`);
  - `joinTeam`'s are the invite, bare and vault anchors and `held.floor` (`src/account/vault.ts:656-665`);
  - `loadChain` includes the local anchor (`src/team/load.ts:24-27`).

  In D's window, a `rekey` or `secureAccount` on the remover's own device verifies the fork from the lagging floor. It writes the fork into the new bundle's floor and the vault anchor, although this device's local anchor had verified the real version.
- **Evidence:** read from the code, not reproduced. Same window as D.
- **Fix:** add the local anchor (`ports.anchors`, when present) to both root lists, and to §5.9's text. A root only adds constraints: a planted local anchor can only fail the team, which A9 can already do (TH-20).
  - Delta: one root in two lists. Class: small. Product cost: none.

### F. A removed owner can make an invite anchored below the removal at any time

- **Kind:** wrong premise (the accepted wording). **Severity:** low.
- **Actors:** A4, a removed owner, with A2.
- **Disposition:** correct the text.
- **Where:** `ticketSignature` covers `("invite-ticket", teamId, invitePublicKey, invitee)` with no version (§3.5), and the join checks it against the tip it verifies (`vault.ts:667`).
  - A removed owner holding an old anchor makes an invite after the removal, anchored below it. With A2 forking from there, the join is proven in the fork.
  - TH-38 and the integration guide speak of "an invite made before the removal", which reads as if new links were safe.
- **Evidence:** read from the code.
- **Text:** TH-38 and the integration guide: an invite whose anchor is below a removal, whenever it was made, including by the removed owner.

### G. Small fixes and text

**Kind:** spec → code (error codes, availability), overclaim. **Severity:** low.

1. **Readers don't `checkId` the ids the caller expects.**
   - Affected: `openItem`, `openSubmission`, `inboxLinkKey`, `openSharedItem`.
   - An id of 200 characters, or one with a NUL, gives `TRUST_FAILURE` (`context_mismatch`), where §9 says an invalid argument is `MALFORMED_RECORD`.
   - Reproduced by reviewer 3. The session isn't marked unverified.
   - **Fix:** `checkId` first.
2. **JSON text is malleable while the canonical bytes are not.**
   - `1.0000000000000001`, `-0` and `1e0` parse as the integers they round to; the record hash is unchanged.
   - It needs an integration server whose parser differs, and fails closed (`context_mismatch`).
   - **Accept, document:** the integration guide asks the server to index records by the parsed values.
3. **A repair with an owner's anchor deletes, then sets, the local and vault anchors.**
   - Where: `recovery.ts:177-181`, `member-custody.ts:208-209`.
   - An `advanceAnchor` in another tab between the two leaves the old anchor in place: `unverified`, availability.
   - In a split layout the receiving context's anchor isn't replaced, so the comment "the device it runs on opens the repaired chain" (`recovery.ts:175`) is wrong there.
   - **Text:** the comment. Availability accepted.
4. **After a rotation the server acknowledged and withholds, a session opened again reads `ready` at the older version.**
   - Writes then go under a key the removed member holds (A2 with A4).
   - The rotation already threw `TRUST_FAILURE` (`rollback`), and `members()` lists the member.
   - **Accept:** reported (TH-05).
5. **Smaller race windows.**
   - `remove` and `approve` compute `keep` before `#rotate` reads `before` (`owner.ts:141-144`, 358): a reload in that gap leaves out accounts added at n+1, which only reduces access.
   - A write after the catch-up (`session.ts:309-319`) can land below a version another context verified meanwhile. A2 accepts it; the server's current-version rule is the barrier (§11 rule 6).
   - **Accept:** availability, or the accepted TH-50 barrier.
6. **Dropped (already in the ledger):** `suite` and `v` outside signatures and the record hash (059 G, audit brief area 6b).

## Edit-only

- Text: D, F, G2, G3 (comment), G4, G5, and C's text under any option.
- Small code fixes: A, B, E, G1. These need a plan; A and B are what the action rule requires.

## Stop rule

A (one actor, the writer of a part) and B (A2 alone) are fixes the action rule requires: no freeze candidate. C needs the user's decision. Clean since 069: 070, 071 and 072; this review resets the count.
