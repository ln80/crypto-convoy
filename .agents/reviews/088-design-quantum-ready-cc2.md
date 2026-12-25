# Review 088: design, `cc2` post-quantum key exchange (plan 047)

> Since this review (2026-12-24), the suite `cc2` is named `cc1-xwing` and the inbox link prefix `"2"` is `"3"`: plan 048 merges first and holds `"2"` and D-71. The text below keeps the names it was written with.

Mode: `design`, one fresh-context reviewer given `docs/`, `src/`, `test/` and the proposal, at `108730f` plus the uncommitted plan 047. Read only. The reviewer's reads were cut short: it covered the proposal, protocol §1–§4 and parts of the rest. This session checked B, C, I, L and the listings against the code. The proposal is a design: its findings were read or reasoned, none reproduced by a test.

Answers TH-32 (A1 or A2 alone).

## What it adds

- **Inputs:** `member-kem` records; `cc2` on four record types; a `"2"` inbox link and a public key from the server.
- **State:** none remembered. The suite of a team's chain only rises.
- **Fallback:** a rotation stays in `cc1` while a recipient has no valid `member-kem`. Whoever withholds the record chooses it: the server, or the member.
- **API:** one setting, one argument on `beginSubmission`, fields in the overview. **Duties:** a creation rule, serving the inbox key, PIN wraps encrypted at rest.

## Findings

Dispositions are changes to the proposal, not to the released protocol.

| Id | Kind | Severity | Actors | Disposition | Evidence |
| --- | --- | --- | --- | --- | --- |
| A | Overclaim | High | A1 | Fixed: the goal and the property depend on the PIN wrap duty; wraps copied earlier need `secureAccount`. The reviewer's preference for a server secret mixed into `pinKey` isn't taken: one evaluation returns that secret, so a session thief gains the same | §4.1, §5.1, read |
| B | Missing threat | High | A11 | Fixed: `member-kem` is created only with, or after, its `member-keys` record. Residual: junk at the current version before the vault publishes needs one re-key (as TH-47) | `member-custody.ts` `memberKeysOps`: one atomic batch, numbered from `member-keys`, read |
| C | Missing threat | High | A5 | Fixed: keys with no valid `member-kem` are dropped from the approvals, never the rotation | `owner.ts` `#recipients`: only `STALE_VERSION` drops an approval, read |
| D | Overclaim | Medium | A2 | Accepted, to document in TH-32: the server can delay the switch, or cut the chain for a client with no later anchor | §4.5, reasoned |
| E | Overclaim | Medium | A1 | Fixed: the goal excludes `cc1` inboxes; the integration replaces them | §4.9, read |
| F | Spec gap | Medium | — | Fixed: `member-kem` is published in every `cc2` team, whatever the setting | Plan |
| G | Spec gap | Medium | — | Fixed: new teams start in `cc2` with the setting on | Plan |
| H | Missing threat | Low | A1 + an integration error | Accepted, to document: a transfer's channel stays on the device | §3.8, read |
| I | Spec gap | Low | — | Fixed: documented limit of 200. The reviewer's 213 rests on §4.5's rounded entry; calculated, 221 to 225 | Calculated |
| J | Spec gap | Medium | — | Fixed: the containing record's suite chooses the seal; each hash uses its own record's suite | `chain.ts` `keysHash(record.suite, published)`, read |
| K | Hardening | Low | — | Fixed: a `"2"` value has its own type | `link.ts`, read |
| L | Spec gap | — | — | Dropped: `chain_conflict` already covers a chain that breaks a rule (a gap, a bad `prevHash`) | `chain.ts:66`, `:71`, read |
| M | Missing threat | Low | A thief of the member keys | Fixed: the vault compares the published key with its own | Plan |
| N | Hardening | — | — | Dropped: no attack; X-Wing and ML-KEM bind the recipient's key | Reasoned |

A key libsodium refuses would have failed the rotation while sealing (this session, with C): validity now includes an encapsulation.

## Simpler alternatives

- Taken: the setting no longer decides publishing in `cc2` teams.
- Not taken: signing the seals themselves instead of their hash. The hash is what lets old versions be served without seals later.

Budget: one public record type is **costly** by surface, allowed for a one-actor finding with the user's decision. No remembered state, no new root.

Not covered: §7 beyond inboxes, races between a switch and other rotations, the formal model, an independent cryptographer's reading of the seed derivation. An `adversarial` review follows the spec change.
