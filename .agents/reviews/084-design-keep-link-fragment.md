# Review 084: design, `takeLinkKey({ keep: true })` (plan 045)

Mode: `design`, one fresh-context reviewer given only `docs/`, `src/`, `test/` and the proposal, at `3610b67` (plus uncommitted 1.0.0 release edits). Read only. Change check for plan 045 in this session afterwards (below).

Proposal: an option on the browser helper that validates a link key and leaves it in the address, so a link page survives a reload (doconvoy's share and intake pages broke on reload, their own "Reload page" buttons included). The default stays removal. The product need, not a finding, is what the change answers.

## What it adds

- **Input:** one boolean, `keep`, chosen by the integration per page.
- **Branch:** skip `history.replaceState`.
- **State:** none in the library. For an invalid value under `keep`, the proposal didn't say whether it is removed (**A**).
- **Integration duty:** "no script that reads the address" now holds for the page's whole life, not only until the call.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Spec gap | Low | — | Fixed: `keep` keeps only a valid key; an invalid one is still removed (test added) | `src/browser/take-link-key.ts`, §3.5 |
| B | Missing threat | Medium | A9 (scripts on the page) | Accepted by the user's decision (2026-11-30): the key is readable for the page's whole life; the checklist extends "never log the page address" to "never log or send it, for as long as the page is open" | `scope.md` checklist, D-22 amendment |
| C | Missing threat | Medium | A10 via the screen, A7 | Accepted (same decision): the key is visible in the address bar and kept by session restore | TH-23, D-22 amendment |
| D | Missing threat | Medium | The user → A10 | Accepted (same decision): a copied page address carries the key without the user knowing | TH-23, SP-01 Limit, `using.md` |
| E | Hardening | Low (inbox) / medium (share) | A10 | Accepted: the integration chooses per page; D-22 states that an inbox key grants submissions only (TH-31) and a share key the item | D-22 amendment |
| F | Product | Low | A10 | Text: a one-time link's reload spends a view or is refused by the server; `keep` doesn't change server-side view limits | D-22 amendment (none needed in the library) |
| G | Simplification | — | — | Not taken: the integration could read `location.hash` itself (`openSharedItem` and `submitToInbox` decode the key, `link-client.ts:38`, `inbox.ts:54`). The user chose the library option so the trade-off is documented where integrators read it | — |

Budget: the reviewer rated it **costly** (a lasting integration duty). The user decided (2026-11-30) to take it as an option with the default unchanged; no record, label, error or version changes; API additive.

## Change check (plan 045, this session)

- Every statement that removal always happens now names the exception: §3.5, D-22, `scope.md` (checklist and adapter line), `using.md`, TH-23, SP-01 Limit, the course and the pattern note. `grep -rn "takeLinkKey\|address bar" docs README.md`: the remaining lines (`using.md:22`, `:73`, §7.3, §13 sample) say nothing about removal.
- Code matches §3.5: tests for keep (valid kept, invalid removed) and the default.
- `check:spec`, `npm test` (922), typecheck, build and the package smoke test pass.
- Nothing the action rule counts. The stop rule's count is unchanged: no protocol format changed.
