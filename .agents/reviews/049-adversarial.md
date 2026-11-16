# Review 049: adversarial, fourteenth round (after D-68)

Mode: `adversarial`, with four fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `5ddcb27` (plan 029 committed). Read only; no text or code edited yet.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (812). The stop rule's count is 0 of 2: plan 029 changed the protocol (D-68). Open before this review: 047-A (doconvoy).
- **Fresh-context reviewers.** Four `general-purpose` subagents, each with the adversarial brief, a lens, and no access to `.agents/`, `learning/`, `formal/` or history:
  1. records the server supplies: chain, `member-keys` and the invite proof, wraps and floors, owner operations;
  2. the vault and its custody split: unlock, rotation, `secureAccount`, local storage, transfers;
  3. links and content: items, streams, inboxes, submissions, link values;
  4. implementation discipline: §8 order, encoding, all or nothing, errors, suites, wipes.

  Each wrote and deleted its own throwaway tests (`test/security/zz-*.test.ts`); none remains.
- **This session.** The invite flow actor by actor:
  - a ticket replayed in another team (bound to `teamId`);
  - a removed owner minting tickets (refused);
  - a session thief racing the joiner (either order ends in the real keys proven, or in `foreign-member-keys`, TH-37, TH-47);
  - a server withholding newer versions at a join (the issuer is still in the tip's owners).

  Reproduced A (`test/security/zz-adv049.test.ts`, deleted). Re-ran one reviewer candidate and dropped it: a withheld held record making older keys look like a re-key. Chain verification refuses a roster naming an unpublished record (`src/team/chain.ts:80`, `key_mismatch`), so the overview never runs.
- **Pairs checked:** A2 + A4 (an owner removed since, B), A2 + A10 (D), A2 + A7, A2 + A9, A2 + A11, A7 + A11, A8 + A11, and A2 + an integration error (047-A, still open).
- **Found sound** by the reviewers:
  - The invite proof can't be copied to other keys, accounts or teams, and it is ignored for accounts that hold a version.
  - `reconcile` never approves joins, `outdated` accounts or other owners' re-keys.
  - Handles are pinned by keys hash.
  - Chunk reordering, truncation and a missing final chunk are refused.
  - Buffered reads are all or nothing.
  - Parts can't move between items or from items to submissions.
  - A sealed submission can't move to another id or inbox.
  - base64url and the canonical reader are strict.
  - Every payload is labelled.
  - Strict Ed25519 verification.
  - No vault path gives one actor the account, a proven re-key or a planted root without the account key or a credential.
- **Not checked:**
  - real-browser IndexedDB (eviction, several tabs);
  - `confirmRecoveryPhrase` and `secureAccount` under concurrent tabs;
  - the cc1 suite internals line by line;
  - draft races (a seal retried twice);
  - equivocation on content records (TH-38 for items).

## Findings

### A. The server alone forges or replaces inbox submissions: the inbox record publishes the key senders seal to

- **Kind:** wrong claim, forgeable input.
- **Severity:** high by the rubric (one actor, no integration error, forged content members open, silently).
  - Mitigating context: submissions never claimed an author (TH-31), and anyone holding the link can already submit.
  - What the server gains is the same power for links it never saw, and replacing a genuine submission under its id, which the integration may attribute to a known sender (a request sent to one client).
- **Actors:** A2 alone.
- **Disposition:** fix (decision needed).
- **Where:**
  - §4.9: "public key in clear"; `src/records/inbox.ts:94` writes `publicKey`.
  - `sealSubmission` needs only that key (`src/records/submission.ts:53-68`).
  - `openEnvelope` checks only that the box opens with the inbox secret key and the expected ids (`submission.ts:108-121`).
  - Content write-once is "recommended, not relied on" (§11).
- **Overclaims:**
  - SP-03's Limit says the property "holds against the server alone".
  - TH-06 is marked mitigated.
  - TH-31's actor is A10 only.
- **Evidence:** reproduced. The server reads `publicKey` from the stored `inbox` record, builds a link value from it, and seals "server text" under `sub-1`. Bob's `openSubmission("inbox-1", "sub-1", …)` reads it.
- **Fix (smallest):** drop `publicKey` from the `inbox` record.
  - Members already recompute it from the unwrapped secret key and compare (`inbox.ts:80`); the wrap's associated data then binds the recomputed key.
  - `inboxLinkKey` and `createInbox` return it as today.
  - The server then learns an inbox key only from a link it delivers or sees (TH-21, already accepted).
- **Budget class:** free. It removes a field and a comparison, and adds nothing. It is a layout change to an unreleased record: `inbox` stays v1, and its vectors are regenerated before the freeze (§13).
- **Product cost:**
  - **Integrators:** a server can no longer build an inbox link from the stored record. doconvoy's server-emailed request links (`send_request_delivery`, reminders) must take the link value from the member's client instead, which leaves their exposure unchanged (TH-21, accepted there).
  - **Users:** none.
  - **API:** none.
  - **Data:** v1 inbox records need a reset (doconvoy has no production v1 data).
- **What stays accepted after the fix:**
  - the server can drop submissions (availability, TH-28);
  - it can forge through any link it delivered or saw (TH-21);
  - any link holder can submit (TH-31).

### B. A removed owner with the server forks the chain for any client whose roots predate the removal

- **Kind:** combined attack (missing threat), wrong claim.
- **Severity:** medium (two actors; a joiner's or a new device's items readable by the removed owner).
- **Actors:** A4, an owner of version n removed at n+1 (they keep their signing key, AS-07), with A2.
- **Disposition:** accept and document. **Server-controlled history** group (key transparency, D-11).
- **Where:** `verifyChain` accepts version n+1 when an owner of n signed it (`src/team/chain.ts:73-76`). A client whose every root is at or below n can't tell the removed owner's n+1 from the real one. Such clients include:
  - a joiner with an invite made before the removal (its anchor is n or lower);
  - a new device served an older wrap whose floor is n or lower (accepted, SP-07).

  The joiner's ticket check uses the fork tip's owners, which can keep the issuer (`src/account/vault.ts:538-541`).
- **Evidence:** reproduced by the reviewer:
  1. alice made bob an owner (v3), made an invite, then removed bob (v4).
  2. The server served dave a v4 signed by bob; dave joined.
  3. bob signed a v5 rostering dave; dave opened `ready` at v5.
  4. bob opened his own entry, so he holds dave's new write key.
  5. On the real chain, alice sees dave `awaiting-approval`, proof `invite`, issuer `alice`.
- **Overclaims:**
  - TH-03 and the key hierarchy say a removed owner's signatures "are refused for every later version". So does §6.7 ("refused for all of them").
  - That holds only for clients rooted at or above the removal.
  - TH-38 names only a current owner's key (A6).
- **Text:**
  - TH-03 and §6.7: refused by every client whose roots are at or above the removal. A client rooted below it (an invite made before the removal, a device served an older floor) can be shown a fork the removed owner signs, with the server.
  - TH-38's actor gains "or an owner removed since, for clients rooted below the removal".
  - SP-24 Limit and integration guide: after removing an owner, invite links made before the removal expose their joiners to that fork; make new links.
  - Residual row.

### C. The server can cut the chain at an invite's anchor, so a link whose issuer has since left the owner list still joins

- **Kind:** wrong claim.
- **Severity:** low (the owner then sees the proof as `none`; the joiner sits on a stale floor).
- **Actors:** A2.
- **Disposition:** correct the text.
- **Where:** SP-24 Limit: "A link stops proving when its owner re-keys or leaves the owner list: the join is refused". The joiner checks the ticket against the tip it is served (`vault.ts:538-541`), which a server can cut at the anchor (TH-05).
- **Evidence:** reproduced by the reviewer. erin, served the real chain, gets `bad_signature`; dave, served the chain cut at v3, joins; alice's overview reads dave's proof as `none`.
- **Text:** "the join is refused when the joiner is served the chain past that change; a server can serve it cut at the anchor (TH-05), and owners then see the join unproven".

### D. A streamed read delivers chunks a link holder forged, with the server, before it fails

- **Kind:** overclaim.
- **Severity:** low (two actors; the stream ends in `DECRYPTION_FAILED`, and §3.4 already tells streaming consumers to discard on error).
- **Actors:** A10 (a link-share holder: the item key) with A2.
- **Disposition:** correct the text.
- **Where:**
  - Chunk associated data is the label and the part index under the item key (`src/records/item.ts:37`), which the share link carries.
  - `streamDecryptChunks` yields each chunk once it authenticates and checks the manifest's ciphertext hash only before the final piece (`src/blocks/stream.ts:166-171`).
  - SP-18 says the streaming API "delivers only authenticated chunks"; TH-23 says members refuse a link holder's forged record.
- **Evidence:** reproduced by the reviewer (two forged 4 MiB chunks yielded to a member, then `DECRYPTION_FAILED`).
- **Text:**
  - §3.4 and SP-18's Limit: in a streamed part, a chunk is authenticated by the item key, which a share link carries. A link holder with the server can feed every chunk but the last, and only the end of the stream checks the manifest's hash. A consumer that shows chunks as they arrive shows forged content until the error.
  - TH-23 names streamed reads.

### E. Writers never check ids: a record stored with an id no reader accepts is lost for good

- **Kind:** spec → code.
- **Severity:** low (availability, but the writer has already dropped its plaintext).
- **Actors:** A2 alone, where it assigns item or submission ids (§1 lets it); else an integration error.
- **Disposition:** fix (small: one check per writer).
- **Where:**
  - `checkId` runs only in readers (`src/encoding/json.ts`, `Fields.id`).
  - Unchecked writers:
    - `createVault`'s `accountId`;
    - `createTeam` and `joinTeam`'s `teamId`;
    - the item draft's `seal(itemId)`;
    - `createInbox(inboxId)`;
    - the submission draft's `seal(submissionId)`.
- **Evidence:** reproduced by the reviewer:
  - an item sealed with a 200-byte id, or one with a NUL byte, commits, then `openItem` is `MALFORMED_RECORD` for good;
  - `createTeam` with a 200-byte id commits, then opens `not-joined`.
- **Fix:** every operation that takes an id checks it with the reader's rule before anything is built (`MALFORMED_RECORD`, §9). Delta: one check per entry point; no state.

### F. A `null` entry in a served list crashes with a plain `TypeError`

- **Kind:** spec → code (D-23).
- **Severity:** low (availability, which the server has anyway).
- **Actors:** A2.
- **Disposition:** fix (small).
- **Where:** `nextMemberKeysVersion` (`src/account/member-custody.ts:79`) and `teamsWithForeignKeys` (`src/account/recovery.ts:208`) read `(json as …).memberKeysVersion` from unparsed entries.
- **Evidence:** reproduced by the reviewer: `joinTeam` throws `TypeError` (also `createTeam`, `rekey`, `warnings()`).
- **Fix:** read the field only from an object, else `MALFORMED_RECORD`.

### G. A refused PIN-upgrade write fails the unlock, and each retry spends two PIN evaluations

- **Kind:** spec → code.
- **Severity:** low (availability and PIN budget).
- **Actors:** A2 alone, or a write race.
- **Disposition:** fix (small).
- **Where:**
  - §5.4: "If only the upgrade fails, the unlock stands".
  - `src/account/vault.ts:264-281` commits the device registration and the PIN wrap upgrade in one batch.
  - `#upgradeFailure` is set only when building the wrap throws, not when the store refuses it.
- **Evidence:** reproduced by the reviewer: after an OPRF key rotation, a store refusing the PIN `replace` gave two evaluations per attempt, twice, with the vault still locked.
- **Fix:** commit the upgrade apart from the registration. A refusal sets `#upgradeFailure` (the `pin-upgrade-failed` warning), and the unlock stands.

### H. `status()` ignores the device's account-version floor

- **Kind:** spec → code.
- **Severity:** low (steers the integration to `setup()`, which spends one enrolment and then fails on rollback; no keys exposed).
- **Actors:** A2.
- **Disposition:** fix (small).
- **Where:** `src/account/vault.ts:457` reads `store.getAccountKeyVersion` directly, not through the floor check the unlock uses (`unlock-methods.ts:19-29`). §4.1: "The client never trusts a lower one than it has seen".
- **Evidence:** reproduced by the reviewer: after `rotate`, a server answering null makes `status()` report `not-set-up`, while `unlock()` throws `TRUST_FAILURE`.
- **Fix:** `status()` goes through the same check (`TRUST_FAILURE`, `rollback`).

### I. Secrets left unwiped on some failure paths, and one phrase compared with `===`

- **Kind:** hardening.
- **Severity:** low (A9 reading memory, or a memory image; JavaScript can't guarantee erasure).
- **Disposition:** fix (small, one batch).
- **Where (reviewer's list, read):**
  - `decodeInvite` and `encodeInvite` buffers (`src/encoding/link.ts`);
  - `openTransfer` on a late failure (`src/records/transfer.ts:70-78`);
  - `receiver.openTeam` on failure (`src/team/receiver.ts:53-72`);
  - `openEnvelope`'s content key on a manifest failure (`submission.ts:112-116`);
  - the item key when `openManifest` throws (`src/content/items.ts:26`, `session.ts:192`, `link-client.ts:33`);
  - `derivePinKey`'s PIN bytes before its `try` (`src/account/pin-key.ts:32-35`);
  - `openBundles` on a later bundle's failure (`member-custody.ts:51-57`).
  - `samePhrase` (`src/account/recovery.ts:22-24`) compares phrases with `===`: hash both, then `suite.equal`.
  - `joinTeam` decodes the bare `anchor` after deriving the invite key pair and reading the vault's anchor, against its own comment (§8 order).

### J. Text: three claims stronger than the code

- **Kind:** overclaim.
- **Severity:** low.
- **Disposition:** correct the text.
- §3.5, "a value of one kind is never accepted as another": item keys, inbox keys and transfer requests share one layout and are told apart only by the caller; anchors and invites differ in length. Say so. (This sentence came from plan 029.)
- D-15 and AGENTS.md rule 10, "the application never sees raw keys": code holding the vault can export a team to a receiver it made and open the transfer (TH-39 accepts this). Add: "through the API; a caller holding the vault can export to a receiver of its own".
- Integration guide: `STORE_ERROR` carries the port's own error as its `cause` (`src/ports.ts:193`). An integration whose errors include request bodies shouldn't log the cause.

### K. Accepted, noted

- **Availability:**
  - Duplicate `member-keys` records make the team `unverified` (`chain.ts:79` takes the first match, `owner.ts:200` refuses).
  - An unbounded `member-keys` list costs one verify per entry.
  - A sender declaring a huge part makes a streamed read long (`maxBufferedSize` bounds buffered reads only; the integration sees `parts[].size` first).
  - All are A2 or A10 availability (TH-05, TH-25).
- `secureAccount` without `teamIds` is silent about a team whose wrap the server withholds (D-60 accepts it).
- The testing kit's fake OPRF server uses `@noble/curves` directly: a test double, not a library primitive.

## Edit-only findings

B, C, D and J (text); A's overclaims (SP-03 Limit, TH-06, TH-31) if A is accepted instead of fixed.

## Stop rule

A is a one-actor finding the action rule fixes, and E to I are small fixes: the count stays 0 of 2.
