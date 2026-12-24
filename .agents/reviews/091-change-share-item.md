# Review 091: change, `shareItem` (D-71, plan 048 steps 4 to 6)

Mode: `change`, this session, no fresh-context reviewer. Scope: the writer of link shares and the texts it makes current, on `7737203`.

**Answer.** The code does what §7.3 says and adds no input, state or fallback beyond review 089's. The format didn't change while writing it.

## Checked

- **§7.3 → code.** Ids checked before the store is asked; the `item` record checked (§8); the team key of the record's version, not the current one; no `ready` needed; nothing written.
- **SP-27 → tests.** Each sentence and limit has a test in `share-links.test.ts`, through `shareItem`. The server's view holds no share secret (`server-view.test.ts`).
- **Key lifetimes.** `close()` at every await of `shareItem`: no primitive runs on a wiped key (`key-lifetime.test.ts`). Every key is wiped after the call.
- **Mutations.** Eight, each caught: no `shareId` check, secret or item key not wiped, current version instead of the item's, item key in the link, `shareId` left out of the secret, wrong key wrapped, a store write.
- **The guides**, reread as an integrator.

Not checked: a real browser, DoConvoy.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Hardening | — | — | **Fixed.** The item key wasn't wiped if deriving the secret threw. Only a library bug (a wiped team key) could cause it | `session.ts` |
| B | Stale text | — | — | **Fixed (edit).** The link-page checklist named `takeLinkKey()` only, which refuses a share's secret | `scope.md`, `using.md` |
| C | Spec gap | Low | — | **Fixed (edit).** The guide didn't say to show a link only once its record is stored (it would open nothing), nor never to store a record for a revoked share (its link would work again) | `integration.md` |

090-D is closed. Budget: unchanged from review 089.
