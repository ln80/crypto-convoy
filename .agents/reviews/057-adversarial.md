# Review 057: adversarial, seventeenth round (after plan 032)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each, chosen to avoid the lenses of reviews 049, 052 and 055. Scope: `docs/`, `src/` and `test/` at `acb5e1f`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (829). Review 056 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. contexts and local state: the browser adapter, transfers and the receiver, what the vault hands a session, the PIN and OPRF path;
  2. owner operations and team versions: `versionOp`, owner-key replacement, `reconcile` and approvals, the server with a removed member, an owner key or a session;
  3. content, links and inboxes: items, link shares, the link client, inboxes and submissions, streams.

  Each deleted its throwaway tests (`zz-057a-*`, `zz-057b-*`, `zz-057c-*`); none remains.
- **Found sound:**
  - transfers: prefix, context binding, one open per receiver, newest-first order, entry count and sizes, floors after review 055 A, every bundle checked against its published record;
  - the IndexedDB adapter's slot binding (label, account, team in the AD; `checkId` forbids `\0`), and unreadable values raising an error;
  - sessions get no OPRF or device ports, and nothing public returns raw keys;
  - the OPRF path: one evaluation per derivation, sizes and proof checked, the identity refused;
  - chain rules, `versionOp`, the owner-list rules, D-47's guard in every rotation, invite proofs never driving automatic approval;
  - items, parts and submissions can't be swapped, moved or spliced across ids, indexes, labels or streams; the stream `FINAL` rules; length fields bounded; strict base64url links.
- **Not checked:**
  - the browser adapter in real browsers (B, D-1 and D-2 below rest on known browser behaviour, not a browser run);
  - concurrent `maintainBundles` across vault tabs, and the race in B on the vault anchor and the account version (read, not reproduced);
  - the fuzz project; vault-side `joinTeam` and `secureAccount` internals beyond A.

## Findings

### A. The server hides an account's newest keys, and the owner then approves its retired keys as a "re-key"

- **Kind:** spec → code. **Severity:** high (A2 alone undoes a re-key or `secureAccount` in a team, automatically for an owner's own keys; with whoever copied the retired keys (A7, A9, A8 before the remedy) that is the access, or the owner key, the remedy took away). **Actors:** A2 alone for the rollback; A2 with a holder of the retired keys for the gain. **Disposition:** fix (small).
- **Where:**
  - `statusOf` (`src/team/membership.ts:129-134`) calls any newest listed version the account doesn't hold `rekey-awaiting-approval`, including one **below** the held version. §6.9 defines that status as "newer keys published".
  - `planReconcile` (`membership.ts:191-193`) approves the caller's own "re-key" whenever its session holds that version (D-47), with no check that it is newer.
  - `#reviewedKeys` and `#holdsOwn` (`src/team/owner.ts:219-225`, `:289`) accept any version: an owner's `approve` of another account's handle writes it too.
  - The server chooses the list: `consecutiveEntries` keeps 1..k, so leaving out the top record makes an older one the "newest" (§4.2). Old bundles survive when the clean-up in `maintainBundles` is refused (`src/account/member-custody.ts:316-321`), or in the same session.
- **Evidence:** reproduced by the reviewer.
  1. Owner alice and member bob; a thief copies alice's v1 bundle.
  2. alice runs `secureAccount`; the server refuses the bundle clean-up, and alice's `reconcile` approves her v2 (version 3).
  3. Later, the server leaves alice's v2 record out of the list. alice's `reconcile` returns `approvedRekeys: ["alice"]` and writes version 4 with alice at `memberKeysVersion` 1, and her **v1 signing key** as owner key.
  4. bob opens version 4 `ready`; the only report reads as an ordinary re-key.
  - A same-session variant (`rekey`, `reconcile`, hide v2, `reconcile`) needs no refused clean-up.
  - For a member (bob re-keyed and approved, then v2 hidden), the overview shows `rekey-awaiting-approval` with `memberKeysVersion: 1` and `reconcile` asks a human (`rekey-unproven`); `approve` seals the new team key to bob's retired keys. The out-of-band check (AS-06) passes, since bob did re-key.
- **Why not accepted:** TH-05 accepts delay, not a return to keys a remedy retired. TH-12, TH-13 and SP-23 claim the re-key ends a copy's access; SP-22 says an automatic action never changes an owner key to keys that aren't the account's newest. The audit brief (area 5) already notes that freshness rests on `proofOf`'s version check alone; the owner and human paths don't have it.
- **Fix:** a newest listed version below a version the account holds isn't a re-key: the held record is missing from the list, so the overview fails `TRUST_FAILURE` (`key_mismatch`), as chain verification does for a roster entry naming an unpublished record (§4.2). `#reviewedKeys` refuses a handle not above the held version. Delta: one comparison in two places; no state. Class: small. Product cost: none.

### B. Two contexts of one device can lower the local anchor below a version it verified

- **Kind:** forgeable input (a race the server steers). **Severity:** medium (A2 alone; a later context accepts a chain cut below a removal this device verified, and writes under a team key the removed member holds). **Actors:** A2 alone for the rollback; A4 for the gain. **Disposition:** fix (small).
- **Where:** `advanceAnchor` (`src/team/anchors.ts:7-12`) reads the anchor, then writes it, as two port calls. `AnchorStore` has no compare-and-set (`src/ports.ts:116-120`), and the browser adapter's `get` and `put` are separate IndexedDB transactions (`src/browser/indexeddb-local-key-store.ts:56-77`). `recordVaultAnchor` (`src/account/member-custody.ts:199-202`) and `acceptVersion` (`src/account/unlock-methods.ts:31-36`) have the same shape.
- **Evidence:** reproduced by the reviewer for team anchors: two receivers sharing one anchor store; the server serves one up to 3 and delays the other, which sees 4. Interleaved, the second writes 4 and the first then writes 3. A third receiver given a chain cut at 3 opens `ready` at version 3. The transfer floor doesn't help: the server controls what the vault sees at export. The vault-anchor and account-version variants are read, not reproduced.
- **Why not accepted:** SP-07 says the anchor never goes back once a version is verified; TH-05 accepts only devices that never saw the newer state. Two tabs of one team are ordinary, and the server controls latency.
- **Fix:** the store's write becomes an advance: `setAnchor` (and `setVaultAnchor` outside D-54's `replace`, and `setAccountKeyVersion`) never lowers the stored value, compared and written atomically by the store (§3.7, §12). The browser adapter serializes the compare and the write per slot (for example with the Web Locks API, since AES-GCM can't run inside an IndexedDB transaction). Delta: a port contract rule; no new state. Class: small. Product cost: an integration's own `LocalKeyStore` must implement the rule; doconvoy uses the browser adapter.

### C. An owner's own rotation can be hidden from the session that wrote it

- **Kind:** spec → code. **Severity:** low (A2 with A4: the removing owner keeps writing under the old key, and the removed member reads what it writes; other members held back are TH-05). **Disposition:** fix (small).
- **Where:** `#rotate` (`src/team/owner.ts:337-342`) commits version n+1, reloads, and returns `version: current.version + 1` without checking that the reload reached it. The anchor moves only from the reloaded chain (`src/team/session.ts:323-338`, `anchors.ts`).
- **Evidence:** reproduced by the reviewer: `remove(["bob"])` returns `rotatedTo: 3`; the server then serves the chain up to 2; the session stays `ready` at 2, `beginItem().seal` writes at 2 (a malicious store accepts it), and bob opens the item.
- **Why not accepted:** TH-05 accepts a device that never saw the newer state; this session wrote it and reports it done. TH-14's mitigation ("items created after the next rotation") fails for the removing owner's own writes.
- **Fix:** after the reload, a current version below the one written is `TRUST_FAILURE` (`rollback`) and the session is `unverified`. Delta: one comparison. Class: small. Product cost: none.

### D. Overclaims (edit only)

- **Kind:** overclaim. **Severity:** low. **Disposition:** correct the text.
1. **Non-extractable is not "can't be copied as a file".** §3.7 and the key hierarchy (`docs/key-hierarchy.md:114`) say the local wrapping key's bytes can't be copied as a file. Browsers keep a non-extractable key's bytes in the profile's IndexedDB files: it stops page scripts, not someone with the profile files (A7, a backup). Text: non-extractable keeps the key from scripts; the profile's files, and with them the device key, are as safe as the device. Not checked in a real browser: to the audit brief, area 7.
2. **`takeLinkKey` and history.** D-22, §3.5 and `using.md` say it removes the key from history so history sync can't read it. `history.replaceState` rewrites the session-history entry; the browser has likely already recorded the URL, fragment included, in its history database. Text: it clears the address bar and the session-history entry; the URL may stay in the browser's history (D-22's checklist already lists history and sync as a risk). Not checked in a real browser.
3. **TH-23 "members refuse such a record"** holds through `TeamSession.openItem` only. A member who opens a share link on a page built on `createLinkClient().openSharedItem` gets the link's integrity alone. Reproduced by the reviewer: a forged manifest and part, made with the link's item key, open. Text: the integration guide says to open a link through the member's session when the viewer is a member of that team.
4. **SP-18's streaming Limit** names share-link holders only. A submitter (or the server, D-69) can upload parts that authenticate under its own content key and fail the envelope's hash: a streaming reader gets every chunk but the last before `DECRYPTION_FAILED`. Reproduced by the reviewer. Text: the Limit names submissions too.

### E. The account key isn't wiped when a registration write fails

- **Kind:** hardening (review 049 I's wiping rule). **Severity:** low. **Disposition:** fix (free).
- **Where:** `unlockWithPin` and `recover` (`src/account/vault.ts:266-273`, `:316-319`): if `commit` of the registration throws after the account key was opened, the key isn't wiped. Read, not reproduced.

### F. Noted, already accepted

- **Leaving through a held-back chain** (`currentOwners`): review 055 E, within TH-05.
- **A receiver spent with junk** before parsing (`src/team/receiver.ts:42-43`): availability, the channel is the integration's (TH-39).
- **A phrase thief who lost the race** (A8 with A2): a second owner held back below the approval of the user's new keys approves the thief's proven re-key and writes a fork of the same version. TH-05 with TH-41 and TH-38's two-owner write; members rooted above the approval see `chain_conflict`. Server-controlled history group. Not reproduced.

## Stop rule

A, B and C are fixes the action rule requires: no freeze candidate. Clean since 055: none (056 came before this review).
