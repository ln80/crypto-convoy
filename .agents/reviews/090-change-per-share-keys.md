# Review 090: change, the per-share keys spec (D-71, plan 048)

Mode: `change`, this session, no fresh-context reviewer (review 089 had one for the design). Scope: the spec edits of plan 048 step 1, on `108730f`. No library code exists yet, so nothing here was reproduced by running it.

## Checked

- **SP-27 → protocol.** Each sentence has its section: the secret and wrap (§4.12), opening (§7.3), revocation (§7.3, §11). Its limits match TH-23.
- **D-71 → every document.** All passages on share links in `docs/` and the README. Both forms are described, the new one marked as not released.
- **Older form.** §7.3's text still matches `shareLinkKey`, `openSharedItem` and `takeLinkKey` in `src/`. Today's `takeLinkKey` and `decodeLinkKey` refuse `"2"` with `UNSUPPORTED_VERSION`, and the fragment is removed.
- **`check:spec`** passes. **`npm test`**, on the edits before this review's own text fixes: 943 pass, 1 fails (C). After them, the three test files that read `docs/` were run again.

Not checked: the vectors and `openShare` (not written), typecheck and build (no code changed), DoConvoy.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Overclaim | Low | A10 | **Fixed (edit).** The "who can open what" row said a share link opens the item only while the share is served; someone who opened it may have kept the item key | `key-hierarchy.md` |
| B | Stale text | — | — | **Fixed (edit).** *Deferred* meant "a decision that isn't in v1"; SP-27's decision is accepted but not implemented. SP-18's limit said every share link carries the item key | `security-properties.md` |
| C | Spec → code | — | — | **Open, plan 048 step 3.** The §1 table has two labels that `src/encoding/labels.ts` doesn't: `test/unit/encoding.test.ts` fails. The branch isn't merged before the readers | §1 |
| D | Hardening | — | — | **Open, plan 048 step 4.** `shareItem` derives a secret from the team key. If `close()` wiped that key during a wait, the secret would be computable by anyone (the class of review 067 B). The code holds its own copy and a test closes the session mid-call | §7.3 |

Budget: unchanged from review 089. No new accepted risk beyond 089-H, now stated in §4.12, SP-27 and the integration guide.
