# Review 067: adversarial, twenty-second round (after plan 037)

Mode: `adversarial`, with three fresh-context reviewers in parallel, one lens each. Scope: `docs/`, `src/` and `test/` at `4734534`. Read only; no text or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (854). Review 066 (`change`) was clean, so a clean `adversarial` review here would have made the protocol a freeze candidate.
- **Fresh-context reviewers:**
  1. a team's whole life under each pair of actors the skill lists, with plans 033 to 037's rules;
  2. the account side: PIN and OPRF, recovery, devices, `rotate`, `secureAccount` and its new per-team limit, custody, `LocalKeyStore`, status and warnings, `leaveTeam`;
  3. the content layer (§7, streams, links, inboxes, submissions), races with `close()`, and what the public API reports.

  Each deleted its throwaway tests (`zz-067a-*`, `zz-067b-*`, `zz-067c-*`); this session's `zz-067-repro` is deleted too; none remains.
- **Found sound:** the limit can't be raised (rosters are owner-signed); own approvals count only the newest held bundle; keys below a held version refused; rotations catch up and check the stored record; `createInvite` catches up; `leaveTeam`'s one listing (065 C holds); unlock paths and credential checks; record bindings for items, parts, inboxes, submissions and links; buffered reads all or nothing; a draft closed while sealing, a stream refused once its draft is closed (065 B holds); no internals exported.
- **Not checked:** the formal models; the browser adapter in a real browser; OPRF internals; transfer receivers under A2+A9; races between contexts sharing one `LocalKeyStore`.

## Findings

### A. Plan 037's re-wrap limit is steerable both ways by the server

- **Kind:** spec → code, wrong premise. **Severity:** high (A1) and medium (A2 alone, availability made permanent). **Disposition:** needs a decision.
- **A1, the limit bypassed (A7 with A2; 065 A again):** `heldVersion` returns `undefined` on any `ConvoyError`, `STORE_ERROR` included (`src/account/recovery.ts:147-157`), and an undefined limit re-wraps everything (`src/account/rotation.ts:50-51`). The server fails the chain read during the rotation and serves honestly after: step 2 re-keys from the floors the rotation just wrote, so the team is reported `rekeyed`, not failed. Then hiding the new wrap and keys brings back the copied pending re-key, approved by the owner's own `reconcile`. A planted wrap with a forged floor gives the same. Reproduced by reviewer 1 (`approvedRekeys: ["alice"]`, the copied keys open the new version and are the owner key). §5.11 step 1's "fails step 2 on the same roots" is wrong.
- **A2, the held keys dropped (A2 alone):** the limit's roots are the newest bundle's floor and the vault anchor, below the version that approved the re-key until the vault opens the team again (`recovery.ts:150-152`). The server rolls the chain back to them: the limit is the older roster entry, the approved bundle isn't re-wrapped and is archived with the retired version. Reproduced here and by reviewers 1 and 2: `secureAccount` → `{ rekeyed: ["team-1"], failed: [] }`; the team opens `pending` with keys `[3, 1]`; `warnings()` → `[]`; in a single-owner team, no owner key is left and `owner()` throws `NOT_GRANTED` for good. Hiding the held wrap alone from the rotation's listing, while an older one opens, does the same, and did before plan 037 (TH-28 says the team is reported failed: it is reported re-keyed).
- **Options:**
  1. **Revert the limit; accept 065 A with its premise corrected.** `secureAccount` re-wraps every wrap that opens, as before plan 037. 065 A (a proven re-key copied from the vault while pending, approved after `secureAccount` when the server hides the new keys) is a combined attack, A7 or A9 with A2, accepted like its session variant: TH-12, TH-13, SP-22's Limit, D-47 and §6.9 say a copied proven pending re-key can be approved while the server hides the newer one; nothing reports it until the server lists the newer keys, which are then approved over it. TH-28's text names a held wrap hidden while an older opens: re-keyed from the older, availability, support restore. Class: free (a revert). Product cost: none.
  2. **Keep the limit, fail closed.** An unknown limit fails `secureAccount` for that team before the rotation writes anything, and the limit's roots include the local anchor. A clean device has no local anchor, so A2 (rollback) stays, permanent for a sole owner. Class: medium. Not recommended: it trades a two-actor risk for a one-actor one.
- **Recommendation:** option 1. The direction guide's rule applies: no state or rule added for a combined-actor finding that opens a one-actor one.

### B. `session.close()`, or a reload, while a write awaits its team key stores a record under a zero key

- **Kind:** spec → code. **Severity:** high (the server reads an item's key and every part, or holds an inbox's private key and opens every submission to it; members get `DECRYPTION_FAILED`; write-once, so permanent). **Disposition:** fix (small).
- **Where:** `#teamKey` returns the cached buffer itself (`src/team/session.ts:278`); `close()` wipes every cached key in place (`session.ts:319`), and `#verify` calls `close()` on every reload (`session.ts:354`). `beginItem`'s seal (`session.ts:188`), `createInbox` (`session.ts:220`) and `TeamOwner.#rotate` (`src/team/owner.ts:375`, the `team-key-link` to the previous key) use the buffer after an `await`. The suite's AEAD accepts an all-zero key (`src/suites/cc1/index.ts:109-112`).
- **Actors:** the integration's `close()` timing (a logout or teardown during an upload); or, without any integration error, a reload by a concurrent call in the same session, which the server triggers by refusing a write (`STALE_VERSION`, the retry in `#atCurrentVersion` reloads).
- **Evidence:** reproduced by reviewer 3 for an item seal (`zeroKeyOpens=SERVER-READS: secret text`), `createInbox` (the inbox secret key opens with zeros) and `owner.rotate` (the stored link opens to zeros). The reload path is read, not reproduced (an in-memory sweep didn't hit it).
- **Fix:** `#teamKey` hands each call its own copy, wiped once the call is done; `close()` and reloads wipe only the cache. Delta: none in the protocol. Class: small. Product cost: none. `using.md`'s sentence on `close()` changes: calls in flight complete.

### C. Text (edit only)

- **Kind:** stale text, overclaim. **Severity:** low. **Disposition:** correct the text.
1. **A record version above the held one reads `NOT_GRANTED`** for a `ready` member (`session.ts:273`): the server raised `teamKeyVersion` in an `item` or `inbox` record. `using.md` says a `ready` session's `NOT_GRANTED` on an item means a record the server altered, not an approval to wait for.
2. **D-65's leave acceptance** says "availability only, as withholding": in a team where the account is the sole owner, the result is a team with no owner left (TH-18). The text says so.

### D. Noted

- A part stream never iterated, abandoned, or whose source throws, leaves the draft only discardable (`src/content/draft.ts:64-68`).
- A streamed part's `meta` is copied when the stream completes.

## Stop rule

A needs a decision, B is a fix the action rule requires: no freeze candidate. Clean since 065: 066 only, and this review resets it.
