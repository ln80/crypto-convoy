# Review 059: adversarial, eighteenth round (after plan 033)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `4864001`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (836). Review 058 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. the account vault's own flows: setup, unlocks, devices, `changePin`, phrase setup and replacement, account rotation, `secureAccount`, `joinTeam`, `rekey`, `leaveTeam`, `exportTeamKeys`, each interrupted at every write;
  2. freshness, per-query answers and races: every pair of reads assumed consistent, every read-then-write, two owners, two devices, two tabs, plan 033's rules;
  3. formats, domains and keys used twice: labels, AD and signed payloads, canonical encoding, validation order, the OPRF, Argon2, recovery, invite and transfer parameters.

  Each deleted its throwaway tests (`zz-059a-*`, `zz-059b-*`, `zz-059c-*`); none remains.
- **Found sound:**
  - domain separation: every signed, wrapped, sealed, streamed and keyed-hash payload starts with a distinct label; no key serves two roles whose outputs pass for each other; every reader rebuilds ids from what it expects;
  - canonical encoding (strict base64url, no lone surrogates, bounded integers, unknown fields and trailing bytes refused), the §8 order, strict Ed25519 and X25519, the OPRF proof and pinned keys, Argon2 bounds;
  - credentials checked before the first write in every vault operation, and the opened key wiped on failure (review 057 E);
  - review 057's fixes hold across per-team and per-account queries: held records listed with the roster's hash, keys below the held version refused, proofs checked against the held keys;
  - the transfer's floor (review 055 A), `maintainBundles`' clean-up rule, `reconcile`'s retry re-checking the signer.
- **Not checked:** the browser adapter's real locking; `@noble/curves`' POPRF internals and libsodium; the formal models; the fuzz targets.

## Findings

### A. A rotation the server acknowledges without storing is reported done when another record holds that version

- **Kind:** spec → code. **Severity:** medium (A2 alone, with an ordinary concurrent write by another owner or device; the removed member keeps the current key, or a demoted owner keeps signing, while the integration is told otherwise). **Actors:** A2 alone; A4 or A6 for the gain. **Disposition:** fix (small).
- **Where:** `#rotate` (`src/team/owner.ts:341-349`) checks after the reload only that the current version is at least the one written (review 057 C), not that the record there is the one it built.
- **Evidence:** reproduced by the reviewer. Another owner writes version 3. alice's stale session runs `remove(["bob"])`. The server acknowledges the commit without storing it, and serves the other version 3. The call returns `rotatedTo: 3`, and bob opens version 3 `ready`. Likewise `setOwners(["carol"])` from a stale context returned `version: 4` with alice still an owner.
- **Why not accepted:** TH-38's split view needs two records; here one exists, and the writer's own client misreports it. An honest server refuses the create (`STALE_VERSION`).
- **Fix:** after the reload, the record at the written version must have the hash of the record built; else `TRUST_FAILURE` (`chain_conflict`), the session `unverified` (§6.6 step 6). Delta: one comparison. Class: small. Product cost: none.

### B. A context behind its device's anchor still writes at the old version

- **Kind:** spec → code. **Severity:** medium (A2 accepting a stale write, which rule 6 forbids; a removed member reads the new content). **Actors:** A2 alone; A4 for the gain. **Disposition:** fix (small).
- **Where:** `#atCurrentVersion` and `#writeVersion` (`src/team/session.ts:277-294`) write at the session's in-memory version and never read the shared `AnchorStore`.
- **Evidence:** reproduced by the reviewer. Two contexts of one device: one loads version 3 (bob removed) and the device anchor advances to 3; the other, still at 2, seals an item. The server accepts it at `teamKeyVersion` 2, and bob opens it.
- **Why not accepted:** SP-07 says a client never encrypts with a version older than its anchor, and the anchor is shared by every context of the device (review 057 B). TH-05 accepts only a device that never saw the newer state.
- **Fix:** before a write, read the local anchor; above the session's version, reload first (§7.1). Delta: one port read per write. Class: small. Product cost: none.

### C. `secureAccount` can skip a team silently

- **Kind:** combined attack. **Severity:** low to medium (A2 with whoever copied the keys, A7 or A9: the remedy leaves one team on the copied keys with no report). **Disposition:** fix (small).
- **Where:** `secureAccount` lists the account's teams (`src/account/vault.ts:431`, `accountTeams`), then `rotateAccount` lists the wraps again to re-wrap them (`src/account/rotation.ts:33`). The comment says the rotation "re-wraps the same teams"; the code relies on two server answers.
- **Evidence:** reproduced by the reviewer: hidden from the first listing only, a team is re-wrapped under the new account key but never re-keyed; the report is empty and `warnings()` says nothing. With `teamIds`, it is reported failed; with a new phrase, it later shows `rekey-needed`.
- **Fix:** re-key exactly the teams whose wraps the rotation re-wrapped (one listing, passed from the rotation), plus the product's `teamIds` (§5.11 step 1). Delta: none; a value passed instead of read twice. Class: small. Product cost: none.

### D. A wrap listed twice makes the vault delete its own live wrap

- **Kind:** forgeable input. **Severity:** low (A2 alone; the account loses the team until a support restore or an owner's anchor, after the server is honest again). **Disposition:** fix (small).
- **Where:** `openBundles` (`src/account/member-custody.ts:44-66`) keeps duplicate `memberKeysVersion` entries; `maintainBundles` then treats the copy as an older bundle and batches `replace` and `delete` of the same wrap. `exportTeamKeys` then fails `MALFORMED_RECORD` (`checkBundles` needs strictly decreasing versions).
- **Evidence:** reproduced by the reviewer: `openTeam` committed `[replace k, delete k]`; the testing store refused the batch, so the outcome depends on how a real server applies it.
- **Fix:** two wraps for one version are refused before any write (`TRUST_FAILURE`, `key_mismatch`, as two records for one version are, §4.2). Delta: one check. Class: small. Product cost: none.

### E. The invite ticket doesn't sign the anchor: a rewriter who read the link roots a proven join on a forged team

- **Kind:** overclaim, combined attack. **Severity:** low to medium (A2 with the link's seed: the server delivered or saw the link, or a link-rewriting service; the invitee's devices are rooted on the server's team, and the real owner sees a join proven by its own invite). **Disposition:** decision needed.
- **Where:** the ticket signs `("invite-ticket", teamId, invitePublicKey, invitee?)` (§3.5); the anchor travels unsigned in the same value. `joinTeam` checks the ticket against the owners of the chain the anchor roots (`src/account/vault.ts:562`), and a forged chain can list a real owner's real signing key, its published record and a roster entry sealed to its real encryption key, signed by a co-owner the server made (§4.5 needs only that each owner holds the version).
- **Evidence:** reproduced by the reviewer: a forged v1 with owners alice (her real key) and a fake account; alice's genuine invite with only the anchor swapped; carol's `joinTeam` succeeded on the forged chain, and alice's real overview showed carol `invite`-proven by alice.
- **Overclaim:** SP-24's Limit says a rewrite leaves the join unproven. That holds for a rewriter without the seed (a redirect); one that read the link keeps the proof and moves the anchor.
- **Options:**
  1. **Accept and document.** It is TH-43's class (a link the server saw proves nothing) and TH-04's (an anchor the server saw roots nothing). SP-24's Limit and TH-43 name the forged root; the integration duty to keep links out of the server already covers it. No code.
  2. **Sign the anchor.** The ticket covers `(version, recordHash)`; the joiner's record carries the anchor version so owners can check it against their chain. Small to costly: a ticket and `invite` field change (unreleased, so no new `v`), vectors regenerated, one more chain lookup for owners.
- **Recommendation:** option 1. The attack needs the seed, which the integration already keeps from the server, and with the seed the attacker can also make its own proven join (TH-43); signing the anchor closes only one of the two.

### F. A session can plant a PIN wrap that reads as "set up"

- **Kind:** forgeable input. **Severity:** low (A11 alone, after a phrase-only rotation, D-40: `status().pin` reads `set-up`, `pin-not-set-up` disappears, and every PIN unlock spends an evaluation and fails). **Disposition:** accept and document.
- **Where:** a session may create an account key wrap at the current version (§11); a well-formed PIN wrap with a valid `kdf` can't be told from a real one without an evaluation (`src/account/vault.ts:494`). `changePin` with the phrase replaces it.
- **Text:** TH-44 and D-58: a session can plant a PIN wrap that fails every unlock; the integration offers `changePin` with the phrase when PIN unlocks keep failing.

### G. Text (edit only)

- **Kind:** missing threat, overclaim. **Severity:** low. **Disposition:** correct the text.
1. §5.11 lists the exceptions to "a new PIN that opens the current PIN wrap is refused" (the OPRF service, a session); a server serving the current PIN wrap as absent skips the check too, and with a PIN thief (A8) the old PIN then opens the retired version (SP-19).
2. TH-37: the `foreign-member-keys` warning reads the per-account list, owners the per-team list; the server can hide from the user the keys it shows owners. The warning is a hint the server can suppress.
3. The audit brief and `add-algorithm-suite`: `v` and `suite` are bound by no signature, AD or record hash (payloads carry the protocol label, the chain hash excludes `suite`); harmless with `cc1` alone, to bind when a second suite arrives.

### H. Noted, already accepted

- `leaveTeam` through a held-back chain (review 055 E, TH-05).
- The owner-anchor repair's two steps (review 058 A).
- A stale or older IndexedDB value restored by A9 or A7 (anchors stay linked to the floor; the account version is SP-19's residual).
- `vault.rotate` doesn't refuse a new PIN that opens the current wrap: only `secureAccount` promises it (§5.11).
- `setAccountKeyVersion` failing after a committed rotation: availability, the integration guide's retry (review 055 D).
- One link layout for item keys, inbox keys and transfer requests (§3.5); version 1 not proving every roster entry seals one key (only its signer could split it).

## Stop rule

A, B, C and D are fixes the action rule requires, and E needs a decision: no freeze candidate. Clean since 057: 058 only, and this review resets it.
