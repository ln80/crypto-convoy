# Plan 028: a member can show an inbox's link again (`inboxLinkKey`)

## Context

doconvoy (plan 128 phase 4) wires E2EE v2 into its request page, which today can show an existing request's intake link again. crypto-convoy returned an inbox's link key only from `createInbox` and `replaceInbox`, and the integration guide said to store the link and never rebuild it from the stored `inbox` record (TH-50). A product can only store it on its server, which could then swap the key alone (TH-21); the alternative, the server-built link that doconvoy's emails carry, has the same problem.

The user decided (2026-11-09): add `inboxLinkKey(inboxId)` and accept TH-50's inbox case for rebuilt links, as TH-50 already accepts for items.

## Gate (hardening direction)

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| D-67 | Small | Adds one public method on `TeamSession`, with the reader checks that §7.6 step 1 already runs; no state, fallback, label, record, error or reason. Retires one integration duty (store the link, never rebuild it). | Integrators: may call `inboxLinkKey` instead of storing links; the write-once rule for `inbox` records stays. Users: none. Reach: better, a link can be shown on any device. API: additive |

**Answers:** a product need (doconvoy's "Copy link" on the request page). **Accepted risk:** TH-50 (a holder of a team key version together with the server) for links rebuilt this way: two actors, the same pair TH-50 already accepts for items; a server alone can't change the key (the wrap binds `publicKey` and the ids).

## Design

### D-67: A member can show an inbox's link again

See [decisions.md](../../docs/decisions.md#d-67-a-member-can-show-an-inboxs-link-again).

### Docs

- **protocol.md §7.4:** "Showing an inbox's link again", after creation; §12's interface list gains `team.inboxLinkKey(inboxId) → string`.
- **threat-model.md TH-50:** impact and disposition name rebuilt inbox links (SP-14 Limit, D-67); the index row cites SP-14.
- **security-properties.md SP-14:** Limit (TH-50, D-67), Verification (the new tests), Related threats TH-50.
- **integration.md:** the duty row and "Inbox links" say to use `inboxLinkKey`, never a key from the server.
- **using.md:** "Share and inbox links".
- **retired-terms.json:** "never rebuild" (allowed in D-67).

### Code

- `src/team/session.ts`: `inboxLinkKey(inboxId)`: `fetchInbox`, the team key of its version (`NOT_GRANTED` above the version held), `openInboxKey` (unwrap and recomputed key), wipe, `encodeLinkKey(inbox.publicKey)`. No `ready` precondition (review 045 C).
- `src/records/inbox.ts`: `openInboxKey` wipes the secret key on failure (review 045 B).
- No new record, label or vector: the `inbox` record and its checks are unchanged (`inbox.v1.json`).

### Tests

`test/security/inbox.test.ts` (SP-14):
- the rebuilt link key equals the one `createInbox` returned, and a sender sealing to it is opened by a member;
- a record whose `publicKey` the server changed: refused (`DECRYPTION_FAILED`), no key returned;
- another inbox's record served under this inbox id: `TRUST_FAILURE` `context_mismatch`;
- Limit: a removed member's record at a version they held, served by the server, gives a link to their key (TH-50 reproduced, documented).

## Design review

[Review 045](../reviews/045-design-inbox-link-key.md) (`design`, fresh-context reviewer).

## Execution notes

- **Review 045** found what the server alone can't do (confirmed) and five findings. 045-A (a removed member with the server undoes a replacement, for rebuilt links) is accepted and documented, as the user's decision on TH-50 covers that pair; the current-version rule the reviewer proposed would stop older links being shown again after every rotation. 045-B (wipe on failure), C (no `ready` precondition), D (TH-50 names A6) and E (no fallback to the server) are done.
- **Tests:** `test/security/inbox.test.ts`, "SP-14: showing an inbox's link again (D-67)": the same key as created, from another member; a changed public key (`DECRYPTION_FAILED`); another inbox's record (`context_mismatch`); no record (`STORE_ERROR`); a removed member gets an inbox at a version they held (TH-30) and `NOT_GRANTED` after; the TH-50 Limit, for an inbox made after the removal. `test/unit/public-api.test.ts` allows `inboxLinkKey` (it returns a link string).
- **Change review:** [046](../reviews/046-change-inbox-link-key.md).
