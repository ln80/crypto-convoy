# Review 077: design, plan 042 (review 076's fixes)

Mode: `design`, with one fresh-context reviewer. Scope: [plan 042](../plans/042-review-076-fixes.plan.md) as drafted (`8195e56`), against `docs/`, `src/` and `test/` at `d8c316d`. Read only; no spec or code edited.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (902).
- **Fresh-context reviewer:** given the proposal, `docs/`, `src/` and `test/` only. It ran six probes against today's code (`zz-077-probe`, deleted), simulating the proposed code by tampering with stores and buffers.
- **This session:** the draft rule against a server choosing the error it answers (A, found here too).
- **What the proposal adds:**
  - a frozen id per draft, a stale flag per session;
  - a second look in `#teamKey`, version-based adoption in `#replace`;
  - four wipes.

  No public API.
- **Found sound:**
  - only `#rotate` commits a team key version and then reloads; `approve`, `remove`, `setOwners` and `reconcile` go through it;
  - the draft's own retry after the team version moved, which re-wraps the same item key at n + 1, adds nothing beyond the SP-06 Limit;
  - submission drafts seal locally and never see `STORE_ERROR`;
  - two rotations from one version in one vault: the second is refused by `expected`.
- **Not checked:** the formal models; browser adapters; part E4 against modified code (argued from `session.ts:282-322`).

## Findings

All findings are about the proposal; no new attack on the current code.

### A. The draft rule freezes only on `STORE_ERROR`; the server answers `STALE_VERSION` after storing

- **Kind:** forgeable input (the plan). **Severity:** high for the plan: 076-A stays open against the very actor it names. **Disposition:** change the design.
- **Where:**
  - `commitTeam` maps any `StoreConflictError` to `STALE_VERSION` (`src/team/context.ts:31`), and `#atCurrentVersion` rethrows it (`session.ts:318-320`);
  - `using.md` reads `STALE_VERSION` as "the id is taken", so the documented next step is another id;
  - a same-id retry after a lost reply is `STALE_VERSION` too, which the plan would let un-freeze.
- **Evidence:** reproduced by the reviewer. A store that keeps the item and throws `StoreConflictError`: `seal("item-x")` is `STALE_VERSION`, then `addPart` and `seal("item-y")` succeed, and both items share the key.
- **Design change:** a draft is bound to the id of its first seal that reached the store, whatever came back.
  - After that, only `seal(sameId)` or `discard()`; new parts are refused. A seal refused before the store (`checkId`, `NOT_GRANTED`, a closed session) leaves it open.
  - `partRef` needs no freeze: a reference adds no content under the key.
  - The duty in `using.md` ("open it before sealing again under another id"), which the server defeats, is deleted.
  - An honest id collision means a new draft.

### B. The stale flag gives nothing against the server, and breaks reads

- **Kind:** wrong claim, spec → code (the plan). **Severity:** high for the plan. **Disposition:** change the design.
- **Where:**
  - the plan excludes `STALE_VERSION`, which A2 can answer after storing;
  - a forced reload that A2 serves up to n succeeds, so the flag clears, and the next write is at n;
  - forgetting the keys breaks `openItem`, `shareLinkKey`, `inboxLinkKey` and `openSubmission`, which never catch up (`session.ts:205-263`), with `DECRYPTION_FAILED` on a `ready` session.
- **Evidence:** reproduced by the reviewer for both errors and the rollback reload.
- **Design change:** a **write floor in memory**.
  - Before `#rotate` sends its record, it sets the session's write floor to the version it builds (n + 1).
  - A write or rotation below the floor reloads first. If the session is still below it, the write is `STALE_VERSION` and nothing is sent.
  - The floor stays set whatever the commit or the reload answered (any error, refusals included): the server can't choose a branch.
  - Keys are not forgotten, so reads keep working.
- **Costs:**
  - after an honest failure, writes wait until the chain reaches n + 1: the owner retries the rotation, or another owner's version arrives;
  - a session opened again starts without the floor: an SP-07 Limit;
  - with A2 hiding n + 1 for good, writes are refused (availability, TH-05).
- **Deleted:** `markStale`, the stale flag and its reload branch.

### C. The second look in `#teamKey` turns a fail-closed write into a write below a verified version

- **Kind:** spec → code (the plan, §7.1 step 1). **Severity:** medium. **Disposition:** change the design.
- **Where:** writes take `version` before `#withTeamKey` (`session.ts:314`, 187). A reload to n + 1 during the await, then a second look, opens teamKey_n through n + 1's link and sends a record at n after the session verified n + 1.
- **Evidence:** read from the code, by the reviewer.
- **Design change:** the second look runs only for reads (the item, inbox and submission openers). Writes keep failing closed.

### D. The wipes zero buffers other code still holds

- **Kind:** spec → code (the plan). **Severity:** medium for the plan: it would break owner rotations racing `close()`.
- **Disposition:** change the design (narrow it), and accept the rest as best-effort wiping.
- **Where:**
  - `bundleKeyPairs` returns `encryption.secretKey` as the bundle's own buffer (`src/records/member-keys-wrap.ts:71`), and the vault's `openBundles` does the same (`member-custody.ts:62`): wiping the receiver's `encryptionSecretKey` zeroes the session's key;
  - `ownerSigner()` hands out the signing secret key by reference (`session.ts:417`): `close()` wiping it while `remove()` awaits makes the rotation fail with the wiped-key error. The key-lifetime harness's `close()` sweeps would catch that.
- **Evidence:** reproduced by the reviewer (`ownerSigner` returns one buffer twice; zeroed mid-`remove`, the rotation fails).
- **Design change:**
  - **`exportBundles`:** wipes the bundles it opened in a `finally` (it owns them; `loadChain`, `recordVaultAnchor` and `maintainBundles` can throw first);
  - **the receiver:** wipes only the transfer's signing seeds (`crypto_sign_seed_keypair` copies them);
  - **`close()`:** keeps the member keys. Its doc comment says so ("the team keys; member keys stay until the session is dropped"), and the residual is best effort (rule 6's "best effort", D-21).

  A `withBundles` helper wiping every opened bundle, with `ownerSigner` handing out copies, is left for later: it touches every custody path.

### E. `#replace` covers one of the two orderings

- **Kind:** spec → code (the plan). **Severity:** low (availability). **Disposition:** change the design.
- **Where:**
  - a rotation paused at its switch, then `lock()`, then an unlock that read version a and paused;
  - the rotation ends with the vault locked, as it should;
  - the unlock then opens version a while the device accepted a + 1.

  `acceptVersion` never refuses a version below the one seen (`unlock-methods.ts:31-36`), and `#open` replaces whatever is held (`vault.ts:810-815`).
- **Evidence:** reproduced by the reviewer.
- **Design change:** one rule, in both `#open` and `#replace`: the vault's account changes only to a version at or above the one it holds, and never below the device's accepted version. `lock()` resets.
  - An unlock ending below it wipes its key and throws `STALE_VERSION` ("rotated meanwhile; unlock again").
  - It replaces `#replace`'s identity check.

## Revised design (for plan 042)

1. **076-A:** the draft is bound to its first stored seal's id, whatever came back; new parts refused; `using.md`'s duty deleted.
2. **076-B:** a write floor in memory, set by `#rotate` before it sends. Writes and rotations below it reload, then refuse. Keys kept. An SP-07 Limit for a session opened again.
3. **076-D:** the monotonic version rule in `#open` and `#replace`.
4. **076-E4:** the second look for reads only.
5. **076-E5:** wipes in `exportBundles` (`finally`) and the receiver's signing seeds; `close()` keeps member keys, documented.
6. **Text:** 076-C and E1 to E3 as planned.

Delta: one id per draft, one floor per session, one comparison in the vault, one retry for reads, two wipes. Class: small.

## Stop rule

No finding the action rule says to fix in the protocol: every finding concerns the proposal. The count stays: freeze candidate since reviews 075 and 076.
