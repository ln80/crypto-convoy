# Link pages keep the key in the address bar (crypto-convoy plan 045, doconvoy plan 133)

Status: executed (2026-11-30). Design review 084 (one fresh-context reviewer) rated the option costly and found the copied-address risk (084-D); the user kept the library option and accepted 084-B to F. `keep` keeps only a valid key; an invalid one is still removed (084-A). TH-23 and the SP-01 Limit name the new exposure; ledger residual added. doconvoy vendors `crypto-convoy-3610b67-keep.tgz`, packed from crypto-convoy's uncommitted tree (1.0.0 release edits included). Checked in Chrome: an intake link keeps its fragment through a reload; the abuse link carries none. Not checked in a browser: the share page (same `holdLinkKey`, covered by the unit test).

Saved, once approved, as `crypto-convoy/.agents/plans/045-keep-link-fragment.plan.md` and `doconvoy/docs/plans/133-handoff-keep-link-fragment.plan.md`.

## Context

The share and intake pages (doconvoy handoff SPA) take the link key from the URL fragment before anything else loads (`frontend/app/src/handoff/take-link-key.ts` → crypto-convoy `takeLinkKey()`), and `takeLinkKey` always removes the fragment from the address bar (`history.replaceState`). So a reload, including the pages' own "Reload page" buttons (`IntakeErrorState.tsx`, `ShareErrorState.tsx`, `ui/error-boundary.tsx`), opens the page without its key: the link is broken for that tab, and the user has to find the original link again.

The removal comes from crypto-convoy D-22 and its share-link checklist in `scope.md` ("read the key from the fragment and remove it at once"). What it protects is small:
- The browser's own history already keeps the full address, fragment included (D-22, review 057 D). History sync and extensions can read it there.
- What removal adds is protection from later scripts on the same page and from a glance at the address bar. The checklist already forbids third-party scripts on these pages. In doconvoy, nothing on the handoff pages reads or sends the address, except the abuse link, which already drops the fragment (`handoff/ui/Header.tsx:43`).

The user decided to fix this in crypto-convoy first, so the library and its docs offer keeping the fragment as a supported choice, and then to use it in doconvoy.

## Gate (protocol-change step 0)

- **What it answers:** a product need (links survive a reload). No finding.
- **Class:** Small. One option on a browser helper, plus reworded checklist lines. No record, format, label or error changes. No new state. Released formats are untouched, so this isn't a new protocol version, only a minor, additive API release.
- **Product cost:**
  - Integrators: an optional option; the default is unchanged.
  - Users: none. Links reload.
  - Reach: none.
  - API: additive.

## Part A: crypto-convoy (plan 045)

1. **Design review first** (protocol-change step 8): run a `protocol-review` in `design` mode on this decision, with one fresh-context reviewer, written as `.agents/reviews/084-design-plan-045.md`. If it finds the change over budget, stop and come back to you.
2. **Decision D-22** (`docs/decisions.md`): amend it rather than add a new D entry, since it's the same decision with a softer duty.
   - `takeLinkKey` removes the fragment by default. `takeLinkKey({ keep: true })` validates the key and leaves the address as it is.
   - Rejected: `sessionStorage` to survive a reload, because it writes the key to storage that's readable by any script on the origin.
   - Consequence: an integration that keeps the fragment states that choice. The key stays readable by every script on the page, and by anyone who sees the address bar, for as long as the page is open.
3. **Ripple:** update every statement that removal always happens.
   - `docs/protocol.md` §3.5 (line ~246), `docs/scope.md` checklist (~74, ~102), `docs/using.md` (~155).
   - TH-23 disposition in `docs/threat-model.md` (~617): fold "keeps it in the address bar" into the existing accepted exposure.
   - `learning/course/04-content/03-capability-urls.md` and `learning/patterns/capability-urls.md` (the "removes immediately" lines, per the `maintain-course` skill).
   - New checklist wording: "read the key from the fragment with `takeLinkKey()`; remove it from the address bar unless the page must survive a reload (`keep: true`), and then load no script that reads the address."
   - Add any retired wording to `scripts/retired-terms.json`.
4. **Code** (`src/browser/take-link-key.ts`):
   - Add `keep?: boolean` to `TakeLinkKeyOptions`. When it is set, skip `replaceState`. Validation and return value stay the same.
   - Update the TSDoc.
5. **Tests** (`test/browser/take-link-key.test.ts`):
   - `keep: true` returns the key and never calls `replaceState`.
   - It still throws on a malformed key and leaves the address alone.
   - The default still removes the fragment (existing tests).
   - `public-api.test.ts` needs no change (same exports).
6. **Check:** `npm run check:spec`, `npm test`, `npm run build`.
7. **Change review** (`protocol-review` `change` mode) and a ledger line. Then build the package that doconvoy vendors (`npm pack`, the way plan 131 vendored `1955a30`).

**Note:** crypto-convoy has uncommitted 1.0.0 release work (`README.md`, `SECURITY.md`, `docs/protocol.md`, the ledger and others). My edits to `docs/protocol.md` and the ledger will sit on top of it. I'll touch only the lines above and commit nothing unless you ask.

## Part B: doconvoy (plan 133)

1. **Vendor the new tgz.**
   - Copy it to `frontend/app/vendor/crypto-convoy-<sha>.tgz`, point `package.json` at it, and remove the old one.
   - Run `yarn install` in `frontend` (the workspace root lockfile).
   - Restart Vite with `--force`, the lesson from today's stale-bundle bug.
2. **Keep the fragment** in `src/handoff/link-key.ts`.
   - `holdLinkKey`'s default becomes `() => takeLinkKey({ keep: true })`.
   - Update the header comments in `link-key.ts` and `take-link-key.ts`. They now say the key is read first, before anything else loads, and kept in the address bar so the page can reload (crypto-convoy D-22).
   - The import order in `main.tsx` stays. Reading first still matters, because the router could otherwise drop the fragment.
3. **Router check:** confirm the handoff router doesn't rewrite the URL and drop the hash (for example through a redirect or `navigate`) on the share and intake routes. If it does, carry `location.hash` along.
4. **Tests:** `link-key.test.ts` keeps its cases, plus one asserting that the default reader leaves `location.hash` in place (jsdom).
5. **Invite fragments stay unchanged:** the anchor and invite flows (`e2eev2/core/invite-link.ts`, `features/Encryption/invite-handoff.ts`, `use-invite-return.ts`) still clear their fragment. They redirect onward and never need a reload.

## Verification

- **crypto-convoy:** `npm run check:spec && npm test && npm run build`.
- **doconvoy:**
  - `cd frontend/app && npx vitest run src/handoff src/e2eev2`
  - `npx eslint src/handoff`
  - `npx tsc --noEmit -p tsconfig.app.json`
- **In Chrome, against the local stack:**
  - Create a share link. Open it, reload, and reveal: it works.
  - Use the share error state's "Reload page": the key survives.
  - Open a request's intake link and reload: the form still submits.
  - The abuse link still has no fragment.
