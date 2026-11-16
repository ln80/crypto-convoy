# Review 052: adversarial, fifteenth round (after plans 029 and 030)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `18471c0`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (817). Reviews 050 and 051 were clean; a clean `adversarial` review would make the protocol a freeze candidate again.
- **Fresh-context reviewers**, each with the adversarial brief and no access to `.agents/`, `learning/`, `formal/` or history:
  1. owner operations and their races (§6.5–§6.9);
  2. the cryptographic core line by line (`src/suites/cc1/`, `src/blocks/`, `src/encoding/`), the [audit brief](audit-brief.md)'s area 1, never read line by line before;
  3. the threat model against the code, and the combined-attacker pairs.

  A rate limit interrupted all three, and each resumed where it stopped. Each deleted its throwaway tests (`zz-052-*.test.ts`); none remains.
- **This session.** Plan 030's code:
  - `openedWraps` decrypts on every call, so the new wipes in `openBundles` can't corrupt a cached bundle;
  - the PIN upgrade written after the registration leaves a registered device when it is refused (§5.4);
  - a garbage entry in the account's own keys list now reports `foreign-member-keys` rather than crashing, a false alarm the server could already raise by withholding (D-58).
- **Found sound by the core reviewer**, with throwaway edge-case tests:
  - strict Ed25519 (S = L and S + L, torsion-mixed R and A, the identity with the high bit set);
  - the X25519 low-order list, complete and compared in constant time;
  - secretstream (a PUSH tag, an early or missing FINAL and a short chunk all refused; pull's `false` checked);
  - the AEAD nonce and tag checks;
  - sealed-box context and trailing data;
  - the POPRF client (identity points refused; the DLEQ proof checked against the client's own tweaked key; c + L and s + L refused);
  - base64url, the canonical reader and `utf8`.

  No attack, by one actor or two, on the core.
- **Not checked:**
  - Argon2id at real cost and the WebAssembly memory ceiling in browsers (D);
  - `setOwners`, step-down and `LAST_OWNER` beyond `owner.ts`;
  - §6.2's extension below the loaded chain under adversarial lists;
  - the A2 + A6, A2 + A9, A7 + A11 and A8 + A11 pairs across every §12 operation (read against the spec, not run).

## Findings

### A. An owner can be led to approve a forged re-key of their own account, which takes a single-owner team

- **Kind:** forgeable input, spec → code.
- **Severity:** high (one actor, A11 or A2, plus an owner doing what the overview tells them; in a single-owner team, the team is lost for good).
- **Actors:** A11 under the owner's account (the server's rule 8 allows the next version), or A2.
- **Disposition:** fix (small).
- **Where:**
  - The overview lists the owner's own account as `rekey-awaiting-approval` and raises `rekeys-awaiting-approval` naming the owner, with `action: "approve"` (`src/team/membership.ts:151-152`).
  - `approve`, `rotate({ approve })` and `setOwners({ approve })` never check the caller's own keys against the bundles its session holds (`src/team/owner.ts:125-129`, `#rotate` 299-312).
  - That check is D-47's, and only `planReconcile` makes it (`membership.ts:186-189`).
  - The rotation then takes the caller's owner signing key from the approved record (`src/team/rotation.ts:49-54`).
- **Evidence:** reproduced by the reviewer:
  1. A forged `member-keys` v2 is published under alice's account.
  2. `approve([aliceHandle])` makes v3: alice's owner key and roster entry are now the attacker's.
  3. alice's next open is `pending` and `owner()` is `NOT_GRANTED`.
  4. Nobody else can repair it.
- **Why not accepted:** TH-37 accepts an owner approving another account's unproven request without the out-of-band check. For the caller's own account, the library knows the answer: §6.9 says `reconcile` "replaces only the caller's own owner key, with keys its session holds" (D-47). Every other path skips that rule.
- **Fix:** in every rotation, an approval of the caller's own account is accepted only for keys a bundle of its session holds (the `selfHeld` check), else `TRUST_FAILURE` (`key_mismatch`) before anything is written. The overview reports such keys of the caller as foreign, never as a request to approve.
- **Delta:** one check and one status branch; no state. Class: small.

### B. An invite seed is never used up: every past invitee can make `invite`-proven joins for any account

- **Kind:** wrong claim, missing threat.
- **Severity:** medium (two actors to pass the overview silently; alone, reported by `invite-shared`).
- **Actors:**
  - a removed member (A4) or a current one (A5) who joined with an invite, or an invitee who never joined or was turned down, with A2 or A11;
  - or A4 alone (reported).
- **Disposition:** decision needed.
- **Where:** a ticket binds only the team and the invite public key (`src/records/member-keys.ts:67`). It holds while its issuer stays an owner with the same signing key: no use limit and no invitee (D-68 rejected an expiry).
- **Overclaims:**
  - SP-24: "a member who isn't an owner, and a removed owner can't produce a proof", while every past invitee can;
  - TH-37: "a first join proven by an invite needs the link, which a session thief doesn't see";
  - the integration guide: "a one-time key";
  - TH-43 names only leaked links.
- **Evidence:** reproduced by the reviewer (A2 + A4):
  1. bob joined with alice's invite and was removed.
  2. alice invited carol out of band.
  3. The server published keys under "carol", proven with bob's old seed.
  4. Once alice's floor had moved past bob's records, the server withheld them.
  5. `invite-shared` disappeared, carol read as proven by alice, and `approve` sealed the team key to the server's keys.

  A11 + A5 reproduced too, with `invite-shared` raised.
- **Options:**
  1. **Bind the invite to the version it was made at.** The ticket signs `(teamId, invitePublicKey, version)`, and a proof counts only while no approval has happened since that version. Invites die at the next rotation. Small, but every approval rotates, so a batch of invites must all be joined before the first approval; that is a UX cost.
  2. **Bind the invite to the invitee's account.** `createInvite({ accountId })`: the ticket signs the account, and the proof counts only for it. Small; it closes the reuse completely when the inviter knows the account id, and the product can always pass it when the invitee already has an account. An invite for a new account is made after sign-up, or with no binding (today's behaviour, reported by `invite-shared`).
  3. **Accept and document.** SP-24, TH-37, TH-43 and the guide say a seed works for whoever holds it until its issuer re-keys or leaves.
- **Recommendation:** option 2, with option 3's text for unbound invites.

### C. The server can make a member's next keys version unusable for good

- **Kind:** forgeable input.
- **Severity:** medium (A2 alone; availability, permanent; with A7, a device thief keeps receiving versions because the member can't re-key).
- **Actors:** A2.
- **Disposition:** fix (small).
- **Where:**
  - `nextMemberKeysVersion` takes one above the highest published version (§5.9, `member-custody.ts:74-80`).
  - A server listing a forged record at version 2^32 − 1 makes the next version overflow: `rekey` is `MALFORMED_RECORD`, and the same squat blocks a join.
  - The overview shows that record as the newest, so only it can be approved (`owner.ts:212`).
  - TH-47 relies on the server's next-version rule (rule 8), which only an honest server keeps.
- **Evidence:** reproduced by the reviewer (`rekey` with the phrase throws `MALFORMED_RECORD`).
- **Fix:** a version above the next one a consecutive history allows (one above the highest version with every lower version published) is left out of the list, as a record that fails its checks is (§4.2, D-58). The writer numbers from the consecutive history, and readers ignore gapped records. A server then needs one record per version to push the counter, which a 2^32 bound makes impractical.
- **Delta:** one rule in the list reader; no state. Class: small.

### D. Text and robustness, from the core reviewer

- **Kind:** spec → code and overclaim.
- **Severity:** low.
- **Disposition:** fix or correct the text, small.
- **Empty final chunk:** the stream reader accepts an empty FINAL chunk after a full one, so one plaintext has two encodings under one key. Only the key holder can make it, and the manifest hash pins the bytes; but §3.4 says "no empty chunk after it", and another implementation would refuse it. Refuse it in `src/blocks/stream.ts` and add a vector.
- **Malformed OPRF answers:** an identity or invalid evaluated element gets `TRUST_FAILURE` (`bad_signature`), where §5.1 names only `MALFORMED_RECORD` for a wrong size. Say so in §5.1.
- **Argon2id allocation failure:** a WebAssembly allocation failure inside Argon2id at the 1 GiB bound may escape as an untyped error (D-23). The suite wraps it in a `ConvoyError` (not reproduced).
- **Non-canonical X25519 keys:** values p+2 to p+18 are accepted. They are pinned by the keys hash and signed, so nothing can be swapped. §2 states it, for other implementations.

### E. The overview labels another owner's re-key `recovery`

- **Kind:** overclaim (UI).
- **Severity:** low.
- **Disposition:** correct the text, or fix (small).
- **Where:** `proofOf` labels an owner's recovery-proven re-key `recovery` (`membership.ts:104-107`), while `reconcile` sends it to a human as `owner-rekey`. With A8 + A11 against owner A, another owner may read "recovery" as safe and approve it (TH-41, SP-23 Limit).
- **Fix:** the overview names owners' re-keys `owner-rekey` whatever their proof, or the integration guide says a recovery proof never stands for an owner.

### F. Two honest owners writing the same version let the server reverse a removal for everyone but the remover

- **Kind:** combined attack (missing threat).
- **Severity:** medium (A2 alone, with two owners acting in turn: routine with `reconcile` at every owner session).
- **Actors:** A2.
- **Disposition:** accept and document. **Server-controlled history** group (key transparency).
- **Where:**
  1. Owner B removes X at n+1, and the server acknowledges it.
  2. The server serves owner A the chain ending at n.
  3. A's next rotation writes its own n+1, keeping X (its keep list comes from roster n), and the server stores it.
  4. Every client not rooted at B's n+1 follows A's branch, and only B's devices see `chain_conflict`.
- **Overclaim:** TH-38 says a split view "needs an owner key and the server together, since an honest server stores one record per version": here two honest owners each sign once.
- **Evidence:** read (`chain.ts:93-98`, `owner.ts:126, 166`); not reproduced.
- **Text:** TH-38: or the server alone, with two owners writing the same version, each holding the chain to n; the remover's devices see `chain_conflict`. Integration guide: a removal is confirmed only when another owner's client shows it. Residual row.

### G. Accepted, noted

- A server can replay an archived PIN wrap of the old cost, so each new vault spends one extra `enroll` evaluation once (TH-44 names A11; A2 can too). Availability, reported.
- The BIP-39 phrase is case-sensitive: UX only.
- TH-50's remedy ("replace the inbox") doesn't protect a link shown again with `inboxLinkKey` against A2 + A4; §7.4 and D-67 already say so, and TH-50 says it.

## Stop rule

A and C are fixes the action rule requires (A is one actor with an owner following the library's own prompt; C is one actor, availability that a small change fixes), and B needs a decision. The count stays below 2: no freeze candidate yet.
