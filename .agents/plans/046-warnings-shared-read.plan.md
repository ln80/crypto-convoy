# Plan 046: `warnings()` reads each record once

Status: executed (2026-12-23), not released; see the [execution notes](#execution-notes). The user approved the recommended design. The text below is the plan as approved. Part 2 of doconvoy plan 191.

## The problem

**What happens today.** An app asks crypto-convoy "is anything wrong with this account?" by calling `warnings()`. The library reads encrypted records from the key store server and checks them. Two of the checks go through the user's teams, and each fetches everything for itself: the same account-wide list is downloaded again for every team, in each check. That is 4 + 5 requests per team, so 14 for two teams.

**Why it is a problem.** The app calls it on page load and window focus. The user sees bursts of identical requests, which cost latency and server load and grow with every team, and teach the device nothing new.

**What must be solved.** Fetch each record once per call where that is enough, and run both checks on the same copy.

**What must not get weaker.**
- The server is untrusted: every warning raised today is still raised, and hidden or damaged records never read as "all fine".
- An honest key change at the same moment must not raise a false "someone has your keys" alarm.
- Opened keys don't stay in memory longer than today.
- Operations that *write* from these reads keep reading fresh data.

## Recommendation

One list of the account's wraps, then one list of published keys per team, with both checks run on that. Before reporting keys as foreign, list the wraps once more. Cost: **3 + N** requests instead of 4 + 5N.

| Teams (one bundle each) | Today | Shared read, `get` per bundle | **Recommended** |
| --- | --- | --- | --- |
| 1 | 9 | 5 | **4** |
| 2 | 14 | 7 | **5** |
| 3 | 19 | 9 | **6** |
| N | 4 + 5N | 3 + 2N | **3 + N** |

- Counted on the in-memory store. "Today" is the real `warnings()`; the others are a throwaway prototype.
- With several bundles in a team, today costs 2 more requests per extra bundle; the recommended design costs none.
- While something looks foreign, each call costs 1 more request.
- With no readable recovery key, today skips the second check: 3 + 3N (9 for two teams). The recommended cost stays 3 + N.

**Class** ([budget](../guides/direction.md#complexity-budget)): small. No new state, port, duty, warning or user step.
- Integrators: nothing to do.
- Users: fewer false alarms.
- Reach: unchanged.
- API: unchanged.

## Design

1. **`heldKeys(ports, account)`**, new, in `src/account/member-custody.ts`. It lists the wraps once (`openedWraps`). For each wrap that opens, it derives the public keys and wipes the private ones before any further request. It returns, per team and newest first, `{ memberKeysVersion, signingPublicKey, encryptionPublicKey }`: **no private key**.
2. **`teamKeyStates(ports, account)`**, in `src/account/recovery.ts`, replaces `teamsWithForeignKeys`. For each team it:
   - lists the account's published `member-keys` for the team;
   - refuses two wraps at one version, as `openBundles` does;
   - finds each held version's published record in that list. If the list doesn't hold exactly one, it asks for the record with `get`, as today;
   - parses the record (self-signature included) and compares its public keys with the held ones;
   - returns whether the team failed, whether a newer version is published (`consecutiveVersions`, unchanged), and the newest keys' recovery key.

   A record's own failure fails that team only (D-58). `STORE_ERROR` still rejects the whole call.
3. **The re-check.** If any team shows a newer published version, list the wraps **once** more, for all such teams, and judge them again against the published list already read. A re-key writes the published record and its wrap in one batch. A wrap list read *after* the published list therefore holds the wrap of every honest version in it. A team with no wrap left is not reported, as today.
4. **`warnings()`** in `src/account/vault.ts` derives `foreign-member-keys` and `rekey-needed` from those states. Codes, order, actions and the rule "listed once, under foreign keys" don't change.
5. **`checkBundle`** in `src/records/member-keys-wrap.ts` is split so the public-key comparison is shared, not copied.

Unchanged: `openBundles`, `accountTeams`, `rekeyTeam` and `teamsWithOldRecoveryKey`, which only `confirmRecoveryPhrase` will still use.

**Files:** the four above, plus tests. No `docs/` rule changes.

## Security analysis

### 1. Same warnings from one read?

Yes, with one stricter case. The current helpers and the prototype ran side by side on 19 cases:

| Case | Result |
| --- | --- |
| Honest; two bundles; garbage wrap; wrap withheld (D-58, D-60) | Same |
| Foreign keys published; a garbled newer record; the newest wrap withheld (D-43, TH-37) | Same: `foreign-member-keys` |
| Published record withheld, garbled or swapped; one wrap listed twice (D-58) | Same: that team only |
| Record listed far above the history (review 055 E), or with no ids | Same: no warning |
| Recovery wrap missing or unreadable (D-56) | Same |
| Phrase replaced, one team's re-key failed (D-49) | Same: `rekey-needed` |
| Published record listed twice, or hidden from the list but served by `get` | Same, through `get` |
| Record garbled in the list but correct through `get` | **Stricter**: `foreign-member-keys`; today none |

- Only a server contradicting itself produces the last case, and it can raise that warning today by withholding the record.
- A store error rejects the call in every variant.
- D-54's floors play no part: `warnings()` doesn't verify chains.
- SP-25 and SP-26 don't depend on how often a record is read. Their tests stay as they are.

### 2. A server that answers two reads differently

No detection is lost. A held key pair must match the published record, so the server can't swap keys on either read. It can only withhold, and one that answers consistently passes both of today's reads too. The second read caught only a server that contradicted itself by accident.

- Hiding a team from the second wrap list on silences its warning today, and does in the new design. Hiding it from the first list does too. D-60 already accepts that withheld wraps hide this warning.
- The `get` fallback gives the server no useful choice: the same server answers both, and either answer must match the held keys.

### 3. The race with an honest re-key

**The false alarm exists today.** An honest re-key on another device, landing between a team's wrap list and its published list, makes the real `warnings()` answer `foreign-member-keys` with "secure your account". The next call answers nothing.

Another device wrote just before each request in turn, with 3 teams. The table counts the positions that raise a false alarm:

| Honest write on another device | Today (of 19 requests) | Shared read, no re-check (of 6) | **With the re-check (of 6)** |
| --- | --- | --- | --- |
| Re-key of the first team | 2 | 1 | **0** |
| Re-key of the last team | 2 | 3 | **0** |
| `secureAccount` | 6 | 3 | **0** |
| Phrase replaced | 6 | 3 | **0** |

So sharing the read alone does widen the window for later teams, and the re-check closes it. Two re-keys, the second landing at any later request, raise none either.

- **Assumption:** the store's reads see every completed write. doconvoy's DynamoDB store uses consistent reads for both `get` and queries. An eventually consistent store can raise a false alarm, as today.
- **Left as is:** a phrase replaced on another device during the call can show `rekey-needed` once, since the recovery key was read before the new keys. Today that happens at 16 of 19 positions, with the new design at 4 of 6. It is mild and clears on the next call, so it isn't worth another read.

### 4. Key material and locking

- **Confirmed: `warnings()` wipes none of the member keys it opens.** Each call leaves 2N(N + 1) opened bundles for the garbage collector: 4, 12 and 24 for 1, 2 and 3 teams. `openBundles` doesn't wipe the other teams' bundles it filters out, and neither helper wipes its own.
- **They outlive a lock:** with a lock midway, the account key was wiped and all 12 bundles were still there.
- **Severity: low, hygiene.** It needs code that can read the vault's memory, which can already take the account key while the vault is open. What it weakens is "lock forgets". Erasure is best effort in JavaScript anyway.
- **In this plan:** the new path opens N bundles, not 2N(N + 1), and wipes them all before its next request (0 left, measured).
- **Not in this plan:** `openBundles` and `accountTeams` leave keys behind in other operations too. `openTeam` then `close`, and `rekey`, each left 3 of 3 on a two-team account. That touches write paths and needs its own check of who owns each key (see "To decide").
- **Lock midway:** `#hold` keeps the account key alive until the call ends, then `#release` wipes it. The re-check runs under the same hold. `openedWraps` keeps its `assertLive` guard, so a wiped key never reads as "no wraps".

### 5. Who else uses these helpers

| Caller | Uses | Change |
| --- | --- | --- |
| `confirmRecoveryPhrase` | `teamsWithOldRecoveryKey`, right before its write | None |
| `secureAccount` | `accountTeams`, then the rotation's own listing (review 059 C) | None |
| `rekey`, `joinTeam`, `leaveTeam`, `openTeam`, `exportTeamKeys` | `openBundles`, fresh | None |

The states are never kept after `warnings()` returns, and never reach a write.

### 6. Protocol

Implementation only. The protocol says what `warnings()` reports (§12, D-43, D-58), not how many reads it takes. The re-check makes the result closer to D-43's own definition, "newer than every bundle it holds". No decision, label, format, vector or port changes.

## Rejected

| Option | Requests | Why not |
| --- | --- | --- |
| Shared read, `get` per bundle, with the re-check | 3 + 2N | Safe, and the fallback choice: no stricter case, slightly less code. It fetches records the list already returned |
| Shared read without the re-check | 3 + N | Widens the false alarm for later teams |
| Re-check each team before judging it, always | 3 + 2N or more | Pays on every call for a rare race |
| Teams in parallel | Same count | Only latency. A failing team would reject the call, and release the account key, while others still run |
| One query for the account's keys in all teams | 4 | A new port query: a duty for every integrator, a server change and a new access rule |
| Keep answers between calls | Fewer | New state that can hide a theft signal. Refused in plan 191 too |
| Merge `status()` and `warnings()` to share the PIN and recovery wraps | 2 fewer per refresh | New public API for a small gain |

## Tests

Each is shown to fail without its rule (testing guide).

1. **Request budget**, new `test/unit/warnings-requests.test.ts`: 3 + N for 0 to 3 teams, unchanged with two bundles in a team, 4 + N while keys look foreign.
2. **Race**, `test/security/member-rekey.test.ts` (SP-12, TH-37): with 3 teams, an honest re-key, `secureAccount` and a phrase replacement before each request in turn never give `foreign-member-keys`; two re-keys around the re-check don't either. Removing the re-check fails it.
3. **Hostile server**, `test/security/record-archive.test.ts` and `member-rekey.test.ts`: every row of the table in question 1, with exact codes and `teamIds`. Real foreign keys survive the re-check. A team hidden from the second wrap list is tested as a Limit (D-60).
4. **Key lifetime**, `test/security/key-lifetime.test.ts`: every bundle `warnings()` opens is wiped before its next request. The existing lock sweep must also cover the re-check: add an account with foreign keys.
5. **Unchanged callers:** the existing recovery, secure-account and re-key tests pass unedited.

Then `npm run typecheck`, `npm test`, `npm run check:spec`, `npm run build` and `npm run test:package`.

## Steps

1. Branch from `origin/main`. Its content is the same as `feat/read-only-phrase-unlock`.
2. Commit the race and hostile-server tests with the shared read, the re-check and the wipes.
3. Commit the request budget.
4. If the tests add a claim to SP-12's Verification line, update that line. Nothing else in `docs/`.
5. Append execution notes here.

## Release: 1.1.1

A patch: no API, format or rule changes, and stored data is untouched.

1. Bump `package.json`, `package-lock.json` and `src/index.ts`. Merge with CI green.
2. The user creates the GitHub release `v1.1.1`, approves the `npm` deployment, inspects the staged tarball and approves it with 2FA ([RELEASING.md](../../RELEASING.md)).

## doconvoy, after 1.1.1 is published

1. Set `npm:@ln80/crypto-convoy@1.1.1` in `frontend/app/package.json` and `frontend/reader/package.json`, and run `yarn install` from `frontend/`. No Go change.
2. Lower the budgets in `frontend/app/src/e2eev2/core/request-count.test.ts` (expected, not yet run):

   | Workspaces | Load | Focus |
   | --- | --- | --- |
   | 1 | 15 → 10 | 13 → 8 |
   | 2 | 20 → 11 | 18 → 9 |
   | 3 | 25 → 12 | 23 → 10 |

   The workspace page's limit of 24 drops by 9, to 15.
3. Correct plan 191's estimate for part 2 (11 on focus and 13 on load, from the 3 + 2N idea).
4. Run the `e2eev2` tests, then check load and focus in the running app.

## To decide

1. **Approve this design** (3 + N with the re-check), or take the 3 + 2N variant.
2. **The leftover keys in the other operations:** a separate plan (recommended), or part of 1.1.1.

## Not verified

- The prototype was compared through the internal helpers, not through a patched `warnings()`; the existing test suite hasn't run against the new code.
- No fresh-context design review: nothing in the protocol changes. The user may ask for one.

## Execution notes

2026-12-23, branch `fix/warnings-shared-read` from `origin/main`.

- **Built as designed.** The counts are 3 + N on the real `warnings()`, 4 + N while keys look foreign, and unchanged by a second bundle in a team. `checkBundle` shares its comparison through `checkPublicKeys`.
- **Tests:** the hostile-server cases are all in `member-rekey.test.ts`, next to the race, instead of partly in `record-archive.test.ts`. No existing test was edited.
- **Each rule is guarded.** Eight mutations, in copies of the repository, each fail a test: no re-check, no wipe of the bundles, no wipe of the derived signing key, no check for two wraps at one version, no `get` fallback, no key comparison, newer keys never seen, a store error swallowed. The first run let the key comparison and the store error through; their tests were strengthened.
- **`docs/`:** only SP-12's Verification line, for the new tests.
- **Decision 2:** the keys other operations leave in memory stay out of this release, for a separate plan.
- **[Review 087](../reviews/087-design-complexity-plan-046.md)** (`design` and `complexity`, asked by the user after the code): nothing for an attacker to gain. It changed three things:
  - `teamKeyStates` lists the wraps again *before* judging, if any team shows newer keys, and judges each team once: design point 3 above, with the same requests and fewer steps;
  - question 1's "one stricter case" was incomplete. The reverse exists too: `warnings()` no longer notices `get` serving a garbled record while the list is right (087-B, accepted);
  - the "exactly one record" rule had no test that needed it; it has one now.
- **Left:** merge, release 1.1.1, then the doconvoy upgrade.
