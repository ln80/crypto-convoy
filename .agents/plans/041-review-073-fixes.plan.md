# Plan 041: review 073's fixes

Status: draft (2026-11-28), revised after [review 074](../reviews/074-design-review-073-fixes.md) (`design`); awaiting approval of the revision.

## Context

Review 073 (`adversarial`, three fresh-context reviewers) found:
- **073-A, B:** two fixes the action rule requires: a buffered `part()` after `close()` decrypting under the wiped key (one actor, the writer of a part), and a stored rotation reported failed leaving no team re-keyed (A2 alone).
- **073-C:** an account rotation silently undoing what other devices write at the old version (a decision).
- **073-D:** a combined attack whose acceptance rested on a wrong premise.
- **073-E to G:** small fixes and text.

**The user decided (2026-11-28) on 073-C: re-read before the switch** (option 1). The A2-timed form stays an accepted, documented two-actor residual. Option 2, a server compare-and-set on the account's records, was rejected for its cost.

**Review 074 (`design`) changed how the re-read is done**:
- the draft's restart spent a second PIN evaluation (074-A) and missed what `secureAccount` reads first (074-B);
- device wraps in the snapshot gave a session a cheap lever (074-C);
- three listings let the server pass the comparison (074-D).

The revision reads the member wraps once, last, right before the switch, and compares only the PIN and recovery wraps, from the start of the vault method. Review 074-E dropped 073-E's code fix (the local anchor as a root): it would hand A9 and A7 a lever against `secureAccount` and invite joins, for a combined attack. 073-E is accepted with 073-D.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 073-A: `part()` copies its key before awaiting the source; the harness refuses a zero key tried in any run | Small | None in the protocol | None |
| 073-B: a switch that fails with `STORE_ERROR` re-reads the version and the recovery wrap it built, and adopts a stored rotation | Small | One re-read and one check (§5.7) | None |
| 073-C: `rotate` and `secureAccount` read the PIN and recovery wraps first and compare them right before the switch; the member keys wraps are listed once, last | Small | Two `get`s, one comparison, the listing moved (§5.7, §5.11) | Users: a rotation racing a credential change on another device is `STALE_VERSION`; the retry of a replaced phrase is `WRONG_CREDENTIAL` |
| 073-G1: `checkId` at the fetch choke points | Small (availability) | Four checks | None |
| 073-C, D, E, F, G2, G3: text | Free | — | Integrators: four sentences in the integration guide |

- **Integrators:** no new port, method or duty. The integration guide:
  - asks for no account operation on another device while one rotates;
  - says to open the team through the vault after an owner change, before adding a device, re-keying or securing the account;
  - says invites anchored below a removal, whenever made, are suspect;
  - says to index records by their parsed JSON values.
- **Users:** see 073-C's row. No new error code, no second PIN evaluation.
- **Reach:** none.
- **API:** not breaking.

## Design

- **073-A.**
  - `Opened.part()` runs its body with `withKeyCopy`: it copies the key synchronously before its first await and wipes the copy when it ends (`src/content/opened.ts`, as `partStream`). A read started before `close()` completes, as `using.md` says for streams.
  - The key-lifetime harness requires `tried` to be empty in every run, rejected ones included.
  - SP-18, SP-01.
- **073-C (§5.7, §5.11).**
  1. **Credential snapshot.** `rotate` and `secureAccount` read the PIN and recovery wraps at version a (`get`) before anything else: before `typedPhrase`, `#refuseCurrentPin` and any evaluation (074-B).
  2. **Build as today:**
     - the phrase check and the PIN refusal;
     - `pinWrap`, one evaluation (074-A);
     - the recovery wrap and the device wrap under the new key.
  3. **Right before the switch, with no other await between its parts** (074-D):
     1. re-read the PIN and recovery wraps; if either differs from the snapshot (canonical JSON, or absent vs present), `STALE_VERSION`, with nothing written. The user's retry re-runs everything: a replaced phrase then gives `WRONG_CREDENTIAL`, and a replaced PIN is checked again;
     2. list the `member-keys-wrap` records at a, once;
     3. re-wrap them, keeping each floor;
     4. read the local device;
     5. commit.
  4. **Device wraps are never compared.** Other devices are cut by design (D-10, 074-C).
  5. **The window that remains** is the one round trip from the listing to the switch applying. An honest write in it is still lost, and a server can widen it: accepted, and documented in SP-09, SP-26, §5.7 and the integration guide.
  6. **`secureAccount`'s first team listing** stays merged with `rotated.teams` (review 059 C). A team left in the window is reported failed (`NOT_GRANTED`).
- **073-B (§5.7, §6.6 step 6), after the commit.** If `commit` fails with `STORE_ERROR`:
  1. read the current account key version, and the recovery wrap at a + 1 (parsed at a + 1), keeping the new key until then;
  2. if the version is a + 1 and the wrap's `wrappedRecoveryPublicKey` opens under the new key to the public key written, adopt: return as on success, and `secureAccount` re-keys;
  3. otherwise rethrow `STORE_ERROR`.

  `STALE_VERSION` (refused) is unchanged. A partly stored version that the server adopts for us has today's "acknowledged but dropped" outcome (TH-28).
- **073-G1.** `checkId` in `#fetchItem` (`src/team/session.ts`) and `fetchInbox` (`src/content/inbox.ts`), on `submissionId` in `openSubmissionRecord`, and on `teamId` and `itemId` in `openSharedItem` (`src/content/link-client.ts`): `MALFORMED_RECORD` (§9), before the store is called. That covers `openItem`, `shareLinkKey`, `inboxLinkKey`, `replaceInbox` and `openSubmission`.
- **Text:**
  - 073-C:
    - SP-09's Limit and SP-26's Limits: a write on another device at the old version, in the round trip before the switch or when the server times it, is archived by the switch;
    - §5.7 and §5.11: the credential comparison, the late listing, the adoption;
    - the integration guide and `using.md`.
  - 073-D and E: TH-38's Limit and the 049-B residual's wording; the integration guide (open the team through the vault, `openTeam` or `exportTeamKeys`, after an owner change, before adding a device, re-keying or securing the account).
  - 073-F: TH-38 and the integration guide: an invite anchored below a removal, whenever made.
  - 073-G2: the integration guide (index records by parsed values).
  - 073-G3: the comment in `recovery.ts:175` (split layouts: the receiving context's anchor isn't replaced; clear it and transfer again, D-54).

## Steps

One commit each.

1. **Spec.** §5.7 and §5.11 (credential comparison, late listing, adoption), SP-09 and SP-26 Limits, TH-38 (D, E, F), the integration guide, `using.md`. Then `npm run check:spec`.
2. **073-A** and the harness rule.
3. **073-C and B** in `rotateAccount` and the two vault methods.
4. **073-G1** and G3's comment.

## Tests

- **073-A:** review 073's case (a part under zeros, `close()` inside the fetcher) never yields the planted plaintext, and a real part read started before `close()` completes. The harness passes with the stricter rule.
- **073-C**, in `test/security/account-rotation.test.ts`, with a store that holds the rotation's commit:
  - a phone's `confirmRecoveryPhrase` meanwhile makes the laptop's rotation `STALE_VERSION`; the new phrase stays, and the retry with the old phrase is `WRONG_CREDENTIAL`;
  - a phone's `changePin` meanwhile is `STALE_VERSION`;
  - a `createTeam` or a proven `rekey` before the late listing is re-wrapped at a + 1;
  - one PIN evaluation per rotation, counted on the fake OPRF server;
  - a device wrap written meanwhile changes nothing.
- **073-B:** a store that keeps the batch and throws: `secureAccount` re-keys every team and reports them; one that drops it still throws `STORE_ERROR`; another key's switch to a + 1 still throws.
- **073-G1:** each call gives `MALFORMED_RECORD` for a bad id, and the store isn't called.
- **Mutations, each restored, each caught:**
  1. `part()`'s copy;
  2. the credential comparison;
  3. the late listing (moved back to the start: the `createTeam` case fails);
  4. the adoption's recovery-wrap check (without it, a version the server moved alone is adopted).

## Reviews

- **Design review:** [074](../reviews/074-design-review-073-fixes.md). The revision follows its revised design.
- **Change review:** review 075, after execution.
- **Then** an `adversarial` review. Clean since 073: none.

## Execution notes

(none yet)
