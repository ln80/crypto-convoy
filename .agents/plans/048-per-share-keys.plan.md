# Plan 048: per-share keys

Status: proposed (2026-12-24), before any spec or code change. Not approved: it needs the user's decision on the [gate](#gate) and a `design` review first.

## Answers

| Question | Answer |
| --- | --- |
| Is it safe? | Yes, under the conditions of [Security](#security). The server learns nothing new, and a link holder gains nothing over today. It doesn't stop a host that stores a live link. |
| New algorithm suite? | No. It uses `cc1`'s `wrap` and random keys. It adds one record type (`v` 1), two labels and one link prefix. |
| Breaking? | No. Stored records, links and existing calls are unchanged. A key store must accept the new record type before a client writes one. |
| Keep today's share links? | Yes. Reading them is permanent (stored data is forever). `shareLinkKey(itemId)` stays too, but new links should use shares. |
| DoConvoy? | Server and link page first, then new links use shares, then several links per secret. See [DoConvoy](#doconvoy). |

## Context

A share link carries the item's own key (D-22). Every link to an item is therefore the same permanent secret: links can't be told apart cryptographically, and an old link opens the content if the ciphertext ever leaks. D-22 recorded per-share keys for later.

The need comes from the product: DoConvoy wants handoffs embedded in third-party pages, next to other links to the same item, each turned off on its own.

## Goals

1. Each share has its own secret. The item key never travels in a new link.
2. Once a share's record is destroyed, its link opens nothing, even with the item's record and ciphertext.
3. A member can show a share's link again.
4. Links already sent keep working.

Not goals: a code or passcode in the key derivation, recipient keys, inbox links (their key is public; see D-20), and hiding the item key from someone who opened a share.

## Design

### Record `share` (key store, `v` 1, `cc1`)

| Field | Type |
| --- | --- |
| `teamId`, `itemId`, `shareId` | string |
| `teamKeyVersion` | integer n |
| `createdBy` | string (an `accountId`) |
| `createdAt` | integer |
| `wrappedItemKey` | `wrap` output |
| `wrappedShareSecret` | `wrap` output |

`shareSecret` = 32 random bytes, used for this record only.

- `wrappedItemKey = wrap(shareSecret, "share-item-key", teamId, itemId, shareId, itemKey)`: what the link opens.
- `wrappedShareSecret = wrap(teamKey_n, "share-secret", teamId, itemId, shareId, u32 n, string createdBy, u64 createdAt, bytes BLAKE2b-256(wrappedItemKey.nonce ‖ wrappedItemKey.ciphertext), shareSecret)`: what lets a member show the link again. It binds the rest of the record, as `item` does (§4.7).

No KDF: `shareSecret` is already a random 256-bit key (D-04). `shareId` is chosen by the integration, with the rules of every id (§1).

### Link value

`"3"` followed by `shareSecret` in base64url: 44 characters, as today. A `"3"` value has its own type: it is refused as an item key or inbox key, and a `"1"` value is refused as a share secret (`UNSUPPORTED_VERSION`). Plan 047 proposes `"2"` for inbox hashes, so this plan leaves it free.

### Operations

```ts
team.createShare(itemId, shareId)          → { linkKey }   // at the current version, retried once if it moved (as §7.4)
team.existingShareLinkKey(itemId, shareId) → string        // shows the link again
linkClient.openShare(linkKey, teamId, itemId, shareId, shareRecord, itemRecord) → opened
```

- **`createShare`** needs the `ready` state, opens the item's key as a member (§7.2), and stores the record. A `shareId` already used is `STALE_VERSION`, as for an item.
- **`existingShareLinkKey`** unwraps `shareSecret` with the team key, unwraps `wrappedItemKey` with it, and compares the result with the key in the item's own record, in constant time. A difference is `TRUST_FAILURE` (`key_mismatch`).
- **`openShare`** checks both records against the ids the caller expects (§8), unwraps the item key, wipes `shareSecret`, then continues as `openSharedItem`.
- **`takeLinkKey()`** accepts `"1"` and `"3"`. The page then chooses the call from the link's prefix.
- **No `revokeShare`.** Clients never delete public key records (scope, rule 3), so the integration's server removes the record, as it does for items.

`shareLinkKey(itemId)` is documented as the older form. There is no overload with an optional `shareId`: forgetting it would return the permanent key.

### Server rules (§11)

- `share`: identity (team, item, share). Write-once, `teamKeyVersion` must be current. Readable by the team's members, and by whoever the integration lets open that share.
- Serve a share only because the integration's own share is active, never because a record exists: any member can write one.
- To revoke: stop serving the record, then destroy its content and keep its identity used.
- Deleting an item removes its shares.

## Security

| Attacker | Result |
| --- | --- |
| Server alone (A1, A2) | Can't open: it holds two ciphertexts, each under a key it never sees. |
| Server swapping records between shares, items or teams | Refused: the ids are bound in both wraps and checked. |
| Host that stores a **live** link | Opens the item if the integration's checks let it through. **Unchanged from today.** |
| Holder of a link whose record is destroyed, with a leaked ciphertext | Can't open. **New.** Needs the record gone from backups too. |
| Someone who opened the share before it was revoked | May have kept the content or the item key. Unchanged. |
| A former member with the server, forging a share for `existingShareLinkKey` | Refused for an item they couldn't read: they can't wrap its key. For one they could read, they gain nothing they didn't have. |
| A link holder with the server | Can still forge a manifest and parts for other link holders, since the item key is common to all shares (TH-23). Unchanged; members refuse it. |

Conditions:

1. **The item key is still a bearer key.** Whoever opened a share can rebuild a `"1"` link. An integration must not serve an item through an older route with weaker rules than its shares.
2. **Revocation is a server action first.** It becomes cryptographic only once every copy of the record is gone. Texts must not promise more.
3. **D-22 overstates its option**: "the item key never leaves the team" is wrong, since the recipient's client unwraps it. The new wording: it never travels in a link.

## Compatibility

| Combination | Result |
| --- | --- |
| New library, old link or record | Works as today |
| Old link page, new link | `UNSUPPORTED_VERSION`, nothing shown. Hence readers first |
| New client, key store without `share` | `createShare` fails, nothing else is affected |
| Old client in a team that has shares | Unaffected: it never asks for them |

- `RecordKey` gains a member. An integration with an exhaustive TypeScript `switch` over it gets a compile error to resolve; no call changes.
- Two minor releases (§10): **readers** (`openShare`, `takeLinkKey`, the parser, the testing kit's store), then **writers** (`createShare`, `existingShareLinkKey`). An integration doesn't roll its link page back below the reader release once share links exist.
- Plan 047 is independent. A share is symmetric, so it stays `cc1`, and needs adding to 047's list of `cc1` record types. The two plans take their decision, threat and property ids in the order they land.

## Gate

| Change | Class | Product cost |
| --- | --- | --- |
| `share` record, two labels, a link prefix, three calls | Costly by surface: a record type kept forever | Integrators: store and serve one more record type; remove it on revocation |
| `item`, `inbox` and existing links | None | None |

**Answers:** a product need. TH-23 is accepted today, and the attack this closes needs two events (an old link and a leaked ciphertext), so the [action rule](../guides/direction.md#the-action-rule) alone wouldn't justify it. Approving this plan is the user's exception to that rule.

**Users:** no new failure state or step. **Reach:** nothing changes for stateless devices or split layouts.

**Simpler alternative:** several server-side links per item, all carrying the same `itemKey`, with no library change. It gives separate expiry, passcode and revocation, enforced by the server only. It leaves the permanent key in every link, and embeds made that way keep it forever.

**Recommendation:** approve if several links per secret (phase 3 below) is on the roadmap, and land it before the first embed. Otherwise wait: with one link per secret, users would notice no difference.

## DoConvoy

DoConvoy uses the npm release 1.1.1. It gets its own plan in its repository; this is the outline.

**Phase 1, read (library reader release).**
- Key store (`internal/core/e2eev2`): the `share` type in the identity table, batch check, authorizer (`createdBy` is the caller), DynamoDB and memory stores, `Retirable`, the store contract tests, and the frontend mock. The store refuses unknown types today, so this ships before any writer.
- `RevealSecret` returns the share's record beside `ItemRecord`, only when access is granted.
- The link page picks `openSharedItem` for `"1"` and `openShare` for `"3"`.
- Deleting a secret also retires its share records.

**Phase 2, write (library writer release).** Every secret gets one primary share with `shareId = secretId`. The URL shape, the secret model and its events don't change.
- Creation: seal, `createShare`, finalize, show the link.
- "Show link": `existingShareLinkKey`; with no record (an older secret), `createShare`. A failure is shown and **never falls back to `shareLinkKey`**. After a lost reply, `createShare` reports `STALE_VERSION`: read the existing share.
- Older `"1"` links keep opening. They use the same path and rules as the primary share, so they give no way around them.

**Phase 3, several links per secret.** This is where users see the benefit, and most of the work. It needs its own spec:
- a share entity with its own expiry, passcode, view limit and view history, which belong to the secret today;
- a route naming the share, and view sessions per share;
- turning one link off: stop serving, then tombstone its record. Turning the primary off also ends the older `"1"` links;
- embeds use a separate share, never the primary, so one can be turned off alone.

The tombstone replaces the record in place, but database backups keep the old one until they expire. "Revoked" is immediate on the server, and cryptographic only after that.

**Not affected:** intake links, submissions, the server-side passcode check (still a server rule, not part of the key), and the export reader, which uses team keys.

## Left out

| Left out | Why |
| --- | --- |
| A code in the key derivation | Needs an evaluation budget for people with no account. A later `v` of `share` can add it |
| Reserved fields for that code | A new layout is a new `v` (§10); an unused field is a rule to maintain |
| Dropping `wrappedShareSecret` | Members need to copy a link again, and they can already open the item |
| Listing shares in the library | The integration knows its own shares |
| Migrating older links | Impossible for links already sent; they keep working |

## Steps, once approved

1. `design` review of this plan, recorded in the ledger.
2. **Spec:** a new decision that amends D-22; TH-23 and TH-50; SP-01's Limit and a new property ("a destroyed share's link opens nothing"); key hierarchy; protocol §1, §3.5, new §4.12, §7.3, §8, §11, §12, §13; `scope.md` (rules 3 and 6, the link checklist), `integration.md`, `using.md`. `check:spec` passes.
3. **Vectors:** `share.v1.json`: the record, its link value, and refused cases (another team, item or share; swapped wraps; wrong prefix or length; a wrapped key that isn't the item's).
4. **Readers:** parser, link value, `openShare`, `takeLinkKey`, the testing kit's store, fuzzing. Release.
5. **Writers:** `createShare`, `existingShareLinkKey`. Release.
6. **Security tests:** the server's view holds no share secret or item key; records swapped between shares; a forged share refused; two shares of one item, one destroyed, the other opening; no key left after `close()` or a failure; `"1"` links and every existing vector unchanged.
7. `change` review, then DoConvoy's phase 1 with the reader release and phase 2 with the writer release.

## Decisions needed

1. Approve the exception to the action rule, with phase 3 as the reason?
2. Is showing a link again required? This plan says yes, at the cost of one field.
