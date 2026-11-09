# Review 045: design, `inboxLinkKey` (plan 028, D-67)

Mode: `design`, with a fresh-context reviewer (given only `docs/`, `src/`, `test/` and the mode's brief). Scope: D-67 as first drafted in `docs/` (§7.4, SP-14, TH-50, `integration.md`), `src/content/inbox.ts`, `src/records/inbox.ts`, `src/team/session.ts`, at `37958b3` plus the plan's uncommitted edits. Read only, except the fixes listed below, made by plan 028 after the review.

## Checked

- **Baseline.** `check:spec` passed on the draft. Ledger: 2 of 2, no open finding.
- **What the change adds:** one public method; one input, the `inbox` record the store serves for `(teamId, inboxId)`; in the draft, one precondition (access `ready`). No remembered state, no fallback in the library, no new record, label, error or reason.
- **Each actor alone, and the pairs A2 + A11, A2 + A9, A2 + A4, A2 + A6, A7 + A11.**
- **Not checked:** the formal models (the content layer isn't modelled, [audit brief](audit-brief.md) area 10); browsers.

## The server alone

It can't make `inboxLinkKey` return a key of its choosing (read in the code, reproduced by the plan's tests in `test/security/inbox.test.ts`):
- another inbox's or team's record: `parseInbox` checks the ids (`TRUST_FAILURE` `context_mismatch`), and the wrap's context binds them;
- a changed `publicKey`: the unwrap fails (`DECRYPTION_FAILED`), and the recomputed key is compared;
- a low-order point: refused at parse;
- a version above the one held: `NOT_GRANTED`;
- an older record of the same inbox: none exists (write-once; a replacement has a new id).

It can withhold the record (`STORE_ERROR`) or serve one above the session's version (`NOT_GRANTED`): availability only. The risk is an integration that then falls back to its server's copy of the link (TH-21).

## Findings

### A. A removed member with the server undoes a replacement, for rebuilt links

- Kind: combined attack. Severity: Medium. Actors: A4 with A2 (also A5 or A6 with A2, which hold the current key).
- Where: §7.4, `TeamSession.inboxLinkKey`, `#teamKey` (any version from 1 to the one held).
- Evidence: reproduced (`inbox.test.ts`, "Limit (TH-50) … for an inbox made after his removal too").
- A removed member who kept `teamKey_k` builds a record at version k for any inbox id, one created after their removal included, a `replaceInbox` replacement too. A server that breaks write-once serves it, and every member's rebuilt link seals to that key. Before D-67 no sender used a key from a stored record. D-20's remedy, and `replaceInbox`'s comment, didn't say they don't hold for rebuilt links.
- Disposition: **accept and document** (two actors, the TH-50 pair the user accepted for this change). The reviewer's alternative, refusing a record not at the current version (`STALE_VERSION`), is Small, but every rotation (every approval, D-37) would then stop older links being shown again: a product cost the user didn't take. A floor at the last removal would add a rule and a dependency on chain history: not taken.
- Documented in: D-67 Consequence, SP-14 Limit, TH-50 Impact and Actor, §7.4 (both paragraphs), `replaceInbox`'s comment.

### B. The inbox secret key isn't wiped on `key_mismatch`

- Kind: hardening. Severity: Low. Actor: none (memory hygiene).
- Where: `src/records/inbox.ts` `openInboxKey`.
- Evidence: read: the unwrapped key was returned to nobody and not wiped when the size or the recomputed public key failed.
- Disposition: fix, Free. `openInboxKey` wipes it before throwing; §7.4 says "on a failure too".

### C. The `ready` precondition guards nothing

- Kind: simplification. Severity: —.
- Where: the draft's §7.4 and D-67.
- Evidence: read: `openSubmission` doesn't require `ready`; what decides is the record's version and the keys the session holds. A removed member who still holds an inbox's version can open its submissions anyway (TH-30), so showing its link is no gain.
- Disposition: fix, Free: the precondition is gone. Test: a removed member gets the link of an inbox at a version they held, and `NOT_GRANTED` for one created after.

### D. TH-50's actors leave out an owner key

- Kind: wrong claim. Severity: Low.
- Where: TH-50's entry and index row named A4 or A5 only.
- Disposition: edit: A6 added.

### E. What an integration does when `inboxLinkKey` fails

- Kind: missing duty. Severity: Low (an integration error turns it into TH-21).
- Disposition: edit: `integration.md` ("show the error, never a key or link from your server") and D-67's Consequence.

## Edit-only findings

B (code, Free), C, D, E: done in plan 028.
