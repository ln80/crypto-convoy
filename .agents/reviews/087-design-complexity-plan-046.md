# Review 087: design and complexity, plan 046 (`warnings()` reads each record once)

Modes: `design`, with one fresh-context reviewer given only `docs/`, `src/`, `test/` and the change; then `complexity`, in this session, on the same change. Asked by the user after the code was written: is security weaker, and is this more complicated than it needs to be? Scope: `28d82ca` against `1f107eb`. No protocol change.

**Answer.** No actor gains anything it couldn't get before. The change removes a false theft alarm and wipes keys the old code left in memory. The code was a little more complicated than needed: simplified (F, G).

## Checked

- **Baseline:** `check:spec` passes; no open finding.
- **The reviewer** ran the old, the new and a simplified version side by side: six store states with and without foreign keys, and six events before every request.
- **This session** ran the same race for honest writes (plan 046), and the mutations below.

## Design: what the change adds

| Added | Who controls it | What they gain over the old code |
| --- | --- | --- |
| One wrap listing shared by every team | A2; A11 by deleting wraps | Nothing: a stale one looks "newer" and causes a second listing |
| Published records taken from the list | A2 | Nothing: self-signed, and compared with the held keys (B) |
| Fallback: `get` when the list doesn't hold exactly one record | A2 | Nothing: the same server answers both, checked the same way. Two honest re-keys in a row need it |
| Second wrap listing when newer keys show | A2, A11 (bait) | One more request per call, and A below |

- **Pairs:** server and session: A and B only. Whoever holds the account key too can already write a wrap that opens, and so silence the warning. The other pairs gain nothing.
- **Budget:** small. No remembered state, port, public API, integration duty, or new error or warning.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Hardening | Low | A11 or A2; an honest rotation or leave | **Accepted.** Foreign keys seen by the first listing aren't reported if the team's wraps are gone from the second. The old code, once past that team, had already reported them. Only that call's answer: the same deletion before the call hides the team in both (D-60). Reporting the team anyway would raise the false alarm on every `secureAccount` made meanwhile | `teamKeyStates`; SP-12, "or by the end of the call" |
| B | Wrong claim | Low | A2, or a store whose `get` and `list` disagree | **Accepted.** `warnings()` no longer notices `get` serving a garbled `member-keys` record while the list is right. Nothing is trusted because of it: `rekey` still refuses that record. Plan 046 said the only difference was a stricter case; corrected | Plan 046; `member-rekey.test.ts` |
| C | Overclaim | Low | — | **Text, done.** SP-12's Verification said a team "whose records are withheld" is reported. A team with none of its wraps served isn't (D-60): now stated as a Limit | `security-properties.md`, SP-12 |
| D | Residual | Low | An honest phrase replacement or rotation on another device | **Accepted, older than this change.** The credentials are read once, first, so one landing during the call can show `rekey-needed`, `recovery-not-set-up` or `pin-not-set-up` until the next call. Fewer positions than before. Never `foreign-member-keys` | `Vault.warnings` |
| E | Test gap | — | — | **Done.** Taking the first of two listed records passed every test. A different record at the same version is now tested | `member-rekey.test.ts` |
| F | Simplification | — | — | **Done.** Each team was judged, then judged again or deleted. The wraps are now listed again first if needed, and each team is judged once | `teamKeyStates` |
| G | Simplification | — | — | **Done.** A helper repeated `rawField`: now `namesVersion`, beside it | `records/member-keys.ts` |

Evidence: A, B and D were reproduced by the reviewer, A and B are now tests, and D also shows in plan 046's race runs. E was reproduced by mutation. C was read.

Also noted, older than this change: a server that hides version 1 from the published list hides newer keys too. It could hide the newer keys themselves.

## Complexity

- **Code** in the five files touched, without comments: 1365 lines before, 1432 as reviewed, 1424 now.

- **Rules, roots, local values, warnings, error codes, duties:** level. §5–§7 unchanged.
- **Deletion test**, each rule removed in a copy of the repository. All seven fail a test: the second listing, the `get` fallback, "exactly one" match, the comparison with the held keys, one wrap per version, a store error rejecting the call, newer keys.
- **Merge test:** the checks in `carriedRecoveryKey` repeat three of `openBundles` (one wrap per version, parse, compare). Kept apart: `openBundles` returns private keys to operations that need them, and `warnings()` must not hold any. The parsing and the comparison themselves are shared functions.

Alternatives weighed again:

| Alternative | Verdict |
| --- | --- |
| Always list the wraps twice (the reviewer's proposal): no condition | Rejected: one more request on every call, 4 + N, and every bundle opened twice, to save one line |
| Always `get` each record: no matching, B goes away | Rejected: 3 + 2N, to notice a server that contradicts itself and gains nothing by it |
| Drop the second listing | Rejected: the false "secure your account" alarm comes back, more often than before |

## Not covered

- A store whose lists lag behind its writes: a false alarm is possible, as before. doconvoy's reads are consistent.
- Leaving and rejoining a team during a call: reasoned, not run.
- The full `complexity` inventory of the protocol: nothing in it changed.
