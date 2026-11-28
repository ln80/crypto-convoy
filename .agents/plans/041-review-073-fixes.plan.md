# Plan 041: review 073's fixes

Status: draft (2026-11-28), awaiting approval.

## Context

Review 073 (`adversarial`, three fresh-context reviewers) found:
- **073-A, B:** two fixes the action rule requires: a buffered `part()` after `close()` decrypting under the wiped key (one actor, the writer of a part), and a stored rotation reported failed leaving no team re-keyed (A2 alone).
- **073-C:** an account rotation silently undoing what other devices write at the old version (a decision).
- **073-D:** a combined attack whose acceptance rested on a wrong premise.
- **073-E to G:** small fixes and text.

**The user decided (2026-11-28) on 073-C: re-read before the switch** (option 1). The A2-timed form stays an accepted, documented two-actor residual. Option 2, a server compare-and-set on the account's records, was rejected for its cost: new server state and a server contract rule.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 073-A: `part()` copies its key before awaiting the source; the harness refuses a zero key tried in any run | Small | None in the protocol | None |
| 073-B: a switch that fails with `STORE_ERROR` re-reads the version and the recovery wrap it built, and adopts a stored rotation | Small | One re-read and one check (§5.7) | None |
| 073-C: a rotation re-reads the account's records at its version right before the switch, and starts over once if they changed | Small | One listing, one comparison, one retry (§5.7) | Users: a rotation racing another device's write restarts once by itself; twice is `STALE_VERSION`; one racing a phrase replacement is `WRONG_CREDENTIAL` |
| 073-E: the local anchor among `rekey`'s and `joinTeam`'s roots | Small | One root in two lists (§5.9, §6.4, D-54) | None |
| 073-G1: readers `checkId` the ids the caller expects | Small (availability) | One check per reader | None |
| 073-C, D, F, G2, G3: text | Free | — | Integrators: three sentences in the integration guide |

- **Integrators:** no new port, method or duty. The integration guide:
  - asks for no account operation on another device while one rotates;
  - says to open the team through the vault after an owner change;
  - says invites anchored below a removal, whenever made, are suspect;
  - says to index records by their parsed JSON values.
- **Users:** see 073-C's row. No new error code.
- **Reach:** none.
- **API:** not breaking.

## Design

- **073-A.** `Opened.part()` takes `withKeyCopy` around its body, copying the key synchronously before the first await, and wipes the copy when it ends (`src/content/opened.ts`, as `partStream`). The key-lifetime harness requires `tried` to be empty in every run, rejected ones included: a run that tried a zero key is the bug, whatever it returned. SP-18, SP-01.
- **073-C, `rotateAccount`** (`src/account/rotation.ts`, §5.7):
  1. **Snapshot first.** Before `verifyPhrase`, read the snapshot: the listing of `member-keys-wrap` and of `account-key-wrap` at version a (PIN, recovery and every device), as canonical JSON.
  2. **Build as today.**
  3. **Re-read right before the commit.** If the snapshot differs:
     - wipe what was built (the new account key, the bundles);
     - start over once from step 1, which re-runs `verifyPhrase`, so a phrase replaced meanwhile makes the rotation `WRONG_CREDENTIAL` instead of reverting it;
     - a second difference is `STALE_VERSION`.
  4. **What a restart picks up:**
     - a team created, joined or re-keyed meanwhile, which the restart re-wraps;
     - a `leaveTeam`, which it honours;
     - a floor raise, which it keeps.

     A PIN changed meanwhile is overridden by the rotation's own `newPin`, or dropped without one (D-40): that is the rotation's stated intent, and `using.md` says so.

   `secureAccount` runs the same function, so it inherits this. Its first team listing is merged with `rotated.teams` as today (review 059 C).
- **073-B, after the commit.** If `commit` fails with `STORE_ERROR`:
  1. read the current account key version, and the recovery wrap at a + 1;
  2. if the version is a + 1 and the wrap's `wrappedRecoveryPublicKey` opens under the new account key to the public key written, the batch was stored. The rotation returns as on success, and `secureAccount` re-keys the teams. Only this call knows the new key, so nobody else can build that record (§6.6 step 6, review 059 A);
  3. otherwise rethrow `STORE_ERROR`.

  `STALE_VERSION` (refused) is unchanged.
- **073-E.**
  - `rekeyTeam` adds the context's local anchor (`ports.anchors?.getAnchor`) to its roots, unless an owner's anchor is given (that replaces every root, D-54).
  - `joinTeam` adds it to the anchors it checks, both with and without held keys.
  - §5.9 and §6.4 list it; D-54's current rules already count it as a root. A planted local anchor can only fail the team (TH-20).
- **073-G1.** `openItem`, `openSubmission`, `inboxLinkKey` and `openSharedItem` call `checkId` on the ids they are given, before any read: `MALFORMED_RECORD` (§9).
- **Text:**
  - 073-C:
    - SP-09's Limit and SP-26's Limits: a rotation racing another device's write at the old version, with the server timing it;
    - §5.7: the re-read and the adoption;
    - the integration guide and `using.md`.
  - 073-D: TH-38's Limit, the 049-B residual's wording, the integration guide (open the team through the vault, `openTeam` or `exportTeamKeys`, after an owner change, before adding a device).
  - 073-F: TH-38 and the integration guide: an invite anchored below a removal, whenever made.
  - 073-G2: the integration guide (index records by parsed values).
  - 073-G3: the comment in `recovery.ts:175` (split layouts: the receiving context's anchor isn't replaced; clear it and transfer again, D-54).

## Steps

One commit each.

1. **Spec.** §5.7 (re-read, adoption), §5.9 and §6.4 (roots), SP-09 and SP-26 Limits, TH-38 (D, F), the integration guide, `using.md`. Then `npm run check:spec`.
2. **073-A** and the harness rule.
3. **073-C and B** in `rotateAccount`.
4. **073-E and G1.**

## Tests

- **073-A:** `server-view.test.ts`: review 073's case (a part under zeros, `close()` inside the fetcher) gives a closed error, never the planted plaintext. The harness passes with the stricter rule.
- **073-C**, a new `test/security/account-rotation.test.ts` case, with a store that holds the rotation's commit:
  - a phone's `confirmRecoveryPhrase` meanwhile makes the laptop's rotation `WRONG_CREDENTIAL`, and the new phrase stays;
  - a `createTeam` meanwhile is re-wrapped at a + 1;
  - a proven `rekey` meanwhile keeps its wrap;
  - two changes are `STALE_VERSION`, with nothing written.
- **073-B:** a store that keeps the batch and throws: `secureAccount` re-keys every team and reports them; a batch it didn't keep still throws `STORE_ERROR`.
- **073-E:** review 073 D's window (floor 1, local anchor 4, a forked v4′): `rekey` on the remover's device fails `TRUST_FAILURE` instead of writing the fork into the floor.
- **073-G1:** each reader gives `MALFORMED_RECORD` for a bad id.
- **Mutations, each restored, each caught:** `part()`'s copy; the re-read; the adoption's recovery-wrap check (adopting without it accepts a version the server moved alone); the local anchor root.

## Reviews

- **Design review:** the workflow requires one, because §5.7, §5.9 and §6.4 change. Review 074, `design`, with a fresh-context reviewer, before execution.
- **Change review:** review 075, after execution.
- **Then** an `adversarial` review. Clean since 069: none (review 073 reset it).

## Execution notes

(none yet)
