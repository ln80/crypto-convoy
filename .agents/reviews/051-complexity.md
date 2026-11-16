# Review 051: complexity, after plans 028 to 030

Mode: `complexity`, in this session. Scope: §3.5, §4.2, §5–§7 of `docs/protocol.md`, D-67 to D-69, the integration guide's invite and content sections, `src/account/vault.ts` (`joinTeam`), `src/team/membership.ts`, at `eb9bab7`, against review 044 (`56fcfde`). Read only, except the text edits listed at the end.

## Checked

- **Baseline.** `check:spec` passes; ledger at 0 of 2 since plan 029; open: 047-A (doconvoy). Since review 044:
  - plan 028 (D-67, `inboxLinkKey`);
  - plan 029 (D-68, invite proofs);
  - plan 030 (D-69 and review 049's fixes);
  - reviews 045 to 050.
- **Inventory** of review 044's measures, plus the ones the new plans touch.
- **Retirement, deletion and merge tests** on every rule added since review 044.
- **Decision log:** decisions amended since review 044.
- **Not checked:** the content layer beyond §7.4; the browser adapter (audit brief areas 3, 7).

## Counts

| Measure | Review 044 (`56fcfde`) | Now (`eb9bab7`) | Change |
| --- | --- | --- | --- |
| Roots of trust for a team | 5 | 5 | — The invite's anchor is the invite anchor root; the ticket is checked against the chain's owner list, not a root |
| Local values (§3.7) | 4 | 4 | — |
| Vault warnings | 6 | 6 | — |
| Owner overview warnings | 4 | 5 | +1: `invite-shared` (D-68) |
| Proof kinds | 2 | 3 | +1: `invite` (D-68) |
| Error codes | 14 | 14 | — |
| `TRUST_FAILURE` reasons | 6 | 6 | — |
| Server write ops | 4 | 4 | — |
| Labels (§1) | 25 | 27 | +2: `invite-ticket`, `member-keys-invite` (D-68) |
| Link value kinds (§3.5) | 3 | 4 | +1: invite (D-68) |
| Failures that need a human | — | +1 | A join refused because the link's owner re-keyed or left: the owner makes a new link (D-68) |
| Words in §5–§7 | 6,515 | 6,966 | +7%: plan 028 +97 (§7.4), plan 029 +304 (§6.4 doubled to 402, §6.5, §6.9), plan 030 +50 (§6.7) |
| Words in `protocol.md` | 15,154 | 16,220 | +7%: plan 029 adds 804, mostly §3.5 and §4.2 |
| Decisions | 66 | 69 | +3: D-67, D-68 (supersedes D-32), D-69 (an acceptance, no rule) |
| Accepted residuals | 42 | 46 | +4: TH-50 rebuilt links (045 A), TH-43 (D-68), TH-31 server (049 A), TH-38 removed owner (049 B) |
| Duties table rows | 16 | 16 | — The invite row grew clauses: build on the owner's client, redirects, keep links out of logs, new links after removing an owner |

**Reading.** Plan 029 is the one costly change since review 044: two labels, a link kind, a proof kind, a warning and one human failure. It was taken for a one-actor finding with the user's decision (047-B), as the budget requires. It also retired D-32's design (an `invite` record, three labels, single-use rules) before it was ever built, and it made the anchor code a fallback rather than a step of every join. Plans 028 and 030 added no rule. No root, local value, error or server operation was added.

## Retirement and deletion tests

- **`joinTeam`'s bare `anchor`.** Kept. It looked redundant once invites carry the anchor. But for a link the server delivers, a bare anchor is the honest choice: an invite the server saw lets it make joins that read as proven. Finding A follows from this.
- **`joinTeam` for an existing member** (the D-59 re-join path, unproven, now that `rekey(teamId, { anchor })` does the same with a proof). Kept. Refusing `joinTeam` when keys are published under the account would let a session thief block a joiner by publishing first, which D-43 and TH-47 rule out.
- **The join-side ticket check.** Kept. Without it, a link whose owner re-keyed or left would join silently unproven, and the owner would fall back to the anchor code without knowing why. With it, the joiner learns at once that the link is stale. In review 049 it also caught a forged team that a missing anchor check would have let through.
- **`invite-shared`.** Kept. With an honest server it reliably reports a link used by two accounts: a link leaked by mail or chat (TH-43). Review 048 A records that a server can trigger or hide it.
- **"Both `invite` and `anchor` may be given".** Kept: free. Both go into one list of roots, with no branch of their own.
- **Nothing added since review 044 exists only for a combined-actor attack.**

## Merge test

- The removed-owner qualifier (review 049 B) was written out in full in TH-03, SP-05, the key hierarchy and §6.7. The threat model and the key hierarchy now cite SP-05 and §6.7: B.
- §6.4 step 2 had grown to one long paragraph that mixed the order of checks, the ticket, the keys and the existing-member case. It is now split into ordered sub-steps that match the code: C.
- D-68's mechanism appears in D-68, §3.5, §4.2, §6.4, SP-24, the key hierarchy and the integration guide, one role each. No merge.

## Decision log

- **Amended since review 044:**
  - D-13 (qualifier);
  - D-15 (Consequence);
  - D-59 (Consequence: the `rekey` pointer);
  - D-32 (superseded by D-68).
- None is amended twice since review 044, so no fold is due.
- D-59 has now been amended three times (reviews 019 and 020, plan 030). Its current rule is short, and §6.4 states it, so no fold yet.

## Findings

### A. The integration guide calls a server-delivered invite "unproven", but the overview shows it proven

- **Kind:** wrong claim. **Severity:** medium (an integration following the guide sends `createInvite()` links from its server; owners then see `invite`-proven joins the server can make, and skip the anchor code). **Actors:** A2, with an integration choice the guide steered. **Disposition:** correct the text.
- **Where:** the integration guide listed "a link your server delivered" among unproven joins. A link carrying an invite's seed proves joins for whoever holds it, the server included (SP-24 Limit, TH-43), and the library can't tell which channel carried it.
- **Fix (done):** use `createInvite()` only for links the server never sees. For links the server delivers, put `inviteAnchor()` in the link, which leaves those joins honestly unproven.

### B. The removed-owner qualifier was written out four times

- **Kind:** simplification (merge). **Severity:** none. **Disposition:** correct the text.
- **Fix (done):** TH-03 and the key hierarchy cite SP-05's Limit and §6.7.

### C. §6.4 step 2 split into ordered sub-steps

- **Kind:** simplification (text). **Severity:** none. **Disposition:** correct the text.
- **Fix (done):** four sub-steps (decode, chain, ticket, keys), then the existing-member case. The wording is unchanged.

## Edits applied after this review

A, B and C, with `check:spec` passing.

## Stop rule

No finding the action rule says to fix: A corrects text, B and C tidy it. Since review 049, reviews 050 (`change`) and 051 (`complexity`) found nothing to fix. Neither is `adversarial`, so the next `adversarial` review, if clean, makes the protocol a freeze candidate again.
