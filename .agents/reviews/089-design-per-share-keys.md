# Review 089: design, per-share keys (plan 048)

Mode: `design`, at `1b3b4c8`: this session, and one fresh-context reviewer given `docs/`, `src/`, `test/` and the proposal, without the plan's rationale. Read only. `check:spec` passed before the review. Claims about behaviour were tried in a throwaway prototype on a copy of the library (4 tests, passing, not kept); the rest was read.

Reviewed: the first version of plan 048, with a random share secret wrapped under the team key, in a new key store record.

**Result:** no way found for the server alone to open an item. Two guarantees were overstated, and half of the record can go. The plan was revised; dispositions are changes to the proposal, not to the released protocol.

## What the first version added

- **Inputs:** a `share` record in the key store, a second link prefix, a `shareId`.
- **State:** none remembered by clients; one more record type and identity on the server.
- **Fallbacks:** the version retry; the page choosing the call from the link's prefix.
- **API:** `createShare`, `existingShareLinkKey`, `openShare`, a `RecordKey` variant, a changed `takeLinkKey`.

## Findings

| Id | Kind | Severity | Actors | Disposition | Evidence |
| --- | --- | --- | --- | --- | --- |
| A | Simplification | — | — | **Taken:** derive the secret, `keyedHash(teamKey_n, "share-secret", ids)`, instead of storing it. Removes `wrappedShareSecret`, its hash, the version, the author fields, the retry and the comparison. Found by both reviewers | Prototype: opens, gives the same link again, separates two shares |
| B | Simplification | — | — | **Taken:** no member reads the record back, so it isn't a key record. The integration stores it, like a `submission` (D-25). Removes the key store type, its server rules and the `RecordKey` variant | §4.10, `ports.ts:5`, read |
| C | Overclaim | Medium | A10, with A1 or an integration error | **Fixed:** "a destroyed share opens nothing" holds for the link alone. Whoever opened the share may keep the item key; a copy of the record in a backup or cache keeps the link alive; a malicious server can keep the record | `link-client.ts` `openSharedItem`, read |
| D | Missing threat | Medium | A10 with an integration error | **Fixed:** a past recipient can write `"1"` + the item key. Rule added: outsiders get the item's record and parts only through a link that is still active, old form included | `link-client.ts`, read |
| E | Overclaim | Low | A4, A5 or A6, with A2 | **Fixed:** the comparison in `existingShareLinkKey` trusted the item's own record, which the same pair can forge (TH-50). Gone with A; the remaining case is TH-50 itself, already accepted | Prototype: a forged item and share pass the comparison |
| F | Forgeable input | Low | A2 on a redirect, or whoever crafts the URL | **Fixed:** the route decides which call opens the link, never the prefix. `takeLinkKey` takes the expected kind, and by default still accepts only `"1"` | §3.5, `take-link-key.ts`, read |
| G | Spec gap | Low | — (a lost reply) | **Fixed by A:** a lost reply gave an error and no link, and a retry read as "id taken" | `store.ts` `commitContent`, read |
| H | Hardening | Low | — (the integration) | **Accepted, to document:** a derived secret comes back if a revoked `shareId` is used again, so ids are never reused | Prototype: the old link opens again |
| I | Overclaim | Low | A10 with A2 | **Fixed:** per-share secrets don't separate recipients from each other: they all learn one item key, so one of them with the server can still show others forged content (TH-23) | §7.3, read |
| J | Spec gap | Low | — | **Fixed:** §3.5 calls the first character a format version. It gets a table of prefixes: `"1"` today's values, `"2"` a share secret. Plan 047 then needs another one | §3.5, read |

**Why the team key and not the item key** (the fresh reviewer proposed the item key). From the item key, each recipient could compute the secrets of the item's other shares, and the item key would be encrypted under a key derived from itself. Neither is an attack here. The team key avoids both at no cost: the same members can compute it.

## Simpler alternative

Several server-side links per item, all carrying the item key, need no library change. They give separate rules and revocation enforced by the server alone. Per-share keys add one thing: a leaked link nobody opened stays useless against a later leak of the content. That takes two events, so the action rule doesn't ask for it; it is a product decision.

## Budget of the revised proposal

One record format, one member call, one link call, one option. No key store change, remembered state, fallback or retry. Still **costly** by its integration duties (store the record, gate the item by active link, destroy on revocation, never reuse an id), for those who use shares only. It needs the user's decision.

## Not covered

Vectors, fuzzing, the DoConvoy routes themselves, a formal model (shares touch no chain or roster), an independent cryptographer's reading. The forgeability table gets its rows (`share` record, share link value) with the spec change. A `change` review follows it.
