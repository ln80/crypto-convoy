# Plan 034: review 059's fixes and acceptances

## Context

Review 059 (`adversarial`) found four fixes the action rule requires (A to D), a decision (E), an acceptance (F) and text (G). The user decided (2026-11-17): **accept and document 059-E**; fix the rest.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 059-A: a rotation's reload must find the record it built | Small | One hash comparison; `versionOp` returns the hash | None |
| 059-B: writes and rotations catch up to the device's anchor | Small | One port read per write | A rotation built below another context's version is `STALE_VERSION` |
| 059-C: `secureAccount` re-keys every team the rotation re-wrapped | Small | A value passed, not read twice | None |
| 059-D: two wraps for one version fail that team; the rotation re-wraps one | Small | One check, one de-duplication | None |
| 059-E: accepted | Free | SP-24 Limit, TH-43 | None beyond keeping links out of the server |
| 059-F: accepted | Free | TH-44, D-58, integration guide | Integrators offer `changePin` with the phrase when PIN unlocks keep failing |
| 059-G: text | Free | §5.11, TH-37, `add-algorithm-suite`, the audit brief | None |

## Design

- **A:** `versionOp` returns the record's hash; `#rotate` compares it with the reloaded record at the written version (the current one, or from `chainFrom` when newer exists): another is `TRUST_FAILURE` (`chain_conflict`), the session `unverified` (§6.6 step 6). SP-07.
- **B:** `#atCurrentVersion` reads the local anchor and reloads when it is above the session's version (§7.1 step 1); `#rotate` does the same and stops with `STALE_VERSION` if the version moved (§6.6 step 1), since its plan was built on the older one. SP-07.
- **C:** `rotateAccount` returns the teams it re-wrapped; `secureAccount` adds them to the first listing (§5.11 step 1). SP-11.
- **D:** `openBundles` refuses two wraps for one version (`key_mismatch`) before any maintenance write; `rotateAccount` re-wraps one per identity (§4.3). SP-11.
- **E:** SP-24's Limit and TH-43: a rewriter with the seed moves the anchor, and the join reads proven on a forged team.
- **F:** TH-44 and D-58: a planted PIN wrap; the integration guide's remedy.
- **G:** §5.11's exceptions (a server hiding the PIN wrap), TH-37 (the warning is a hint), `add-algorithm-suite` (bind the suite id before a second suite), the audit brief (area 6b, in review 059).

## Tests

- `member-removal.test.ts`: an acknowledged but unstored removal with another owner's record at that version is `chain_conflict` (A); a stale context's item is first tried at its device's anchor version (B).
- `secure-account.test.ts`: a team hidden from the first listing is re-keyed (C); a duplicated wrap makes its session `unverified` with no `replace` or `delete` sent, and securing still runs (D).
- Four mutations, each restored, each caught.

## Design review

[Review 059](../reviews/059-adversarial.md).

## Execution notes

- Done as designed. **Change review:** [060](../reviews/060-change-review-059-fixes.md).
