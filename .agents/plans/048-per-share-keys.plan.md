# Plan 048: per-share keys

Status: approved by the user (2026-12-24), as an exception to the action rule: DoConvoy will offer several links per secret, and shares ship before the first embed. Design: [review 089](../reviews/089-design-per-share-keys.md). Spec (D-71), readers (1.2.0) and writers (1.3.0) done.

## Answers

| Question | Answer |
| --- | --- |
| Is it safe? | Yes, within the limits of [Security](#security). The server learns nothing new. It doesn't stop a host that stores a live link. |
| New algorithm suite? | No. It uses `cc1`'s keyed hash and `wrap`. It adds one record format (`v` 1), two labels and one link prefix. |
| Breaking? | No. Stored records, links, calls and the key store are unchanged. |
| Keep today's share links? | Yes. Reading them is permanent. `shareLinkKey(itemId)` stays available, deprecated for new links. |

## Context

A share link carries the item's own key (D-22). Every link to an item is therefore the same permanent secret, and an old link opens the content if the ciphertext ever leaks. D-22 recorded per-share keys for later.

The need comes from the product: DoConvoy wants handoffs embedded in third-party pages, next to other links to the same item, each turned off on its own.

## Goals

1. Each share has its own secret. The item key never travels in a share's link.
2. Once a share's record is destroyed, its link alone opens nothing, even with the item's record and ciphertext.
3. A member can show a share's link again.
4. Links already sent keep working.

Not goals: a code or passcode in the key, recipient keys, inbox links (their key is public; see D-20), hiding the item key from someone who opened a share.

## Design

### The share secret

`shareSecret` = keyed BLAKE2b-256(key = `teamKey_n`, message = `enc(string label("share-secret"), teamId, itemId, shareId)`), where n is the `teamKeyVersion` of the item's record.

- Whoever can compute it can already open the item: both need `teamKey_n`.
- It reveals nothing about the team key, the item key or another share's secret.
- It is derived, not stored, so showing a link again reads no share record that someone could have forged. D-04 prefers random keys for what must change on its own; here a new `shareId` is the change.

### Record `share` (`v` 1, `cc1`)

`{ teamId, itemId, shareId, wrappedItemKey }`, with `wrappedItemKey = wrap(shareSecret, "share-item-key", teamId, itemId, shareId, manifestHash, itemKey)` (`manifestHash` added by review 092 B).

The library returns it and the integration stores it, like a `submission` (D-25). It never goes to the key store. A recipient checks it by opening it; nothing in it is shown as fact.

### Link value

`"2"` followed by `shareSecret` in base64url: 44 characters. §3.5 gets a table of prefixes. A `"2"` value is refused as an item or inbox key, and a `"1"` value as a share secret (`UNSUPPORTED_VERSION`). Libraries already released refuse `"2"`.

### Operations

```ts
team.shareItem(itemId, shareId)  → { linkKey, shareRecord }   // creates a share, or shows its link again
linkClient.openShare(linkKey, teamId, itemId, shareId, shareRecord, itemRecord) → opened
takeLinkKey({ kind: "share" })   → string | null              // without `kind`: only "1", as today
```

- **`shareItem`** opens the item as a member (§7.2), derives the secret and wraps the item key. It writes nothing, so it can be repeated: the link is always the same, and a new record replaces the old one harmlessly.
- **`openShare`** checks both records against the expected ids (§8), unwraps the item key, wipes the secret, then continues as `openSharedItem`.
- **The route chooses the call**, never the link's prefix: a page for shares accepts only `"2"`.

### Integration duties

1. Store the share record with the share, and serve it only while the share is active.
2. Give outsiders the item's record and parts **only through a link that is still active**, older links included.
3. To revoke: stop serving, then destroy the record. Deleting an item destroys its shares.
4. **Never reuse a `shareId`:** the same id gives the same link, so a revoked link would work again.

## Security

| Attacker | Result |
| --- | --- |
| Server alone (A1, A2) | Can't open: it never sees the share secret or a team key. |
| Server swapping records between shares or items | Refused: the ids are in the derivation and in the wrap. |
| Host that stores a **live** link | Opens the item if the integration's checks let it through. Unchanged. |
| Holder of a revoked link they never opened, with a leaked ciphertext | Can't open. **New.** |
| Someone who opened the share before | May have kept the item key: still opens leaked content, and can write an old-form link. Duty 2 stops that link. |
| One recipient with the server | Can show other recipients of the item forged content, across shares, as today (TH-23). Members refuse it. |
| A former member | Can compute the shares of items they could already read. Nothing new. |
| A former member with the server | Can forge the item itself, as today (TH-50). |

**Limits to state in the texts.** Revoking is a server action first. It holds against a later leak only once every copy of the record is gone, backups and caches included, and never against someone who opened the share. Removing a member revokes no link.

D-22 says "the item key never leaves the team" of this option. That is wrong, since the recipient's client unwraps it: it never travels in the link.

## Compatibility

| Combination | Result |
| --- | --- |
| New library, old link or record | Works as today |
| Old link page, new link | `UNSUPPORTED_VERSION`, nothing shown. Hence readers first |
| Old client in a team that has shares | Unaffected |

- Two minor releases (§10): **readers** (`openShare`, `takeLinkKey`'s `kind`), then **writers** (`shareItem`). The link page isn't rolled back below the reader release once shares exist.
- Plan 047 (post-quantum) proposed `"2"` for inbox hashes: it takes another prefix, by the user's decision (2026-12-24). A share is symmetric and stays `cc1` there.

## Gate

| Change | Class | Product cost |
| --- | --- | --- |
| Record format, two labels, a prefix, two calls, one option | Small by surface | None unless used |
| The four duties above | Costly: new integration duties | Integrators who use shares |

**Users:** no new failure or step. **Reach:** unchanged for stateless devices and split layouts.

**Answers:** a product need. What it closes needs two events (a leaked link and leaked content), so the [action rule](../guides/direction.md#the-action-rule) alone wouldn't justify it. Approving is the user's exception to that rule.

**Simpler alternative:** several server-side links per item, all carrying the item key, with no library change. Separate rules and revocation, enforced by the server only; embeds made that way hold the permanent key forever.

**Decision (user, 2026-12-24):** approved, for several links per secret, before the first embed. The older form stays available and deprecated.

## DoConvoy

It uses the npm release 1.1.1, and gets its own spec and plan. No Go key store change is needed.

1. **Read** (library reader release): the link page can open a share.
2. **Links** (library writer release), most of the work: a link entity holding its id, its share record, and its own expiry, passcode, view limit and history, which belong to the secret today; its own route and view session; deleting the secret destroys them all.
   - **List** a secret's links: name (for example "Notion page"), creation date (server clock), creator, status, expiry, views and last view. The secret's older link is in the list too, marked as such.
   - **Copy** a link again: `shareItem` with the same ids.
   - **Revoke** one link: it stops at once and its record is destroyed; the others keep working. The confirmation says that someone who already opened it may have kept the content.
3. **Embeds** use their own link, never one shared elsewhere.

To settle in that spec:
- **New secrets:** their first link should be a share too, so no new link holds an item key.
- **Existing secrets:** their old links keep opening on today's route, under today's rules. That route serves only secrets created with an old link, and needs an off switch, or a past recipient could use it to get around a revoked link (duty 2).
- **Deletion:** database backups keep a destroyed record until they expire.

Not affected: intake links, submissions, the export reader, and the passcode, which stays a server check.

## Left out

| Left out | Why |
| --- | --- |
| A code in the key | Needs an evaluation budget for people with no account. A later `v` of `share` can add it |
| A random, stored share secret | Twice the record, plus a key store type, for the same guarantee (review 089 A, B) |
| Migrating older links | Impossible for links already sent; they keep working |

## Steps

1. **Spec (done):** a decision amending D-22; TH-23 and TH-50; SP-01's Limit and a new property (goal 2, with its limits); key hierarchy; protocol §1, §3.5, new §4.12, §7.3, §8, §12, §13; `scope.md`, `integration.md`, `using.md`; the forgeability table.
2. **Vectors (done):** `share.v1.json`: the derivation, the record, the link value, and refused cases (another team, item or share; wrong prefix or length).
3. **Readers (done, released in 1.2.0):** parser, link value, `openShare`, `takeLinkKey`, fuzzing. Release.
4. **Writers (done, released in 1.3.0):** `shareItem`, which holds its copy of the team key across awaits: a secret derived from a wiped (zero) key would be public (reviews 067 B, 090 D); mark `shareLinkKey` `@deprecated`, with no removal date. Release.
5. **Security tests (done):** the server's view holds no share secret or item key; records swapped between shares; a revoked link with every other record; no key left after `close()` or a failure; `"1"` links and every existing vector unchanged.
6. `change` review (done, review 091), then DoConvoy.

## Execution notes

**Step 1, spec (2026-12-24).** D-71 amends D-22. New §4.12 and SP-27, deferred until the code exists so the traceability test doesn't claim it. No new threat: TH-23 and TH-50 cover it. New calls are marked "not released yet" everywhere.

[Review 090](../reviews/090-change-per-share-keys.md) (`change`): two texts fixed; the label test and a key-lifetime check are left to the code.

**Steps 2 and 3, vectors and readers (2026-12-24).** `share.v1.json`, from a generator that uses only libsodium. `records/share.ts`, `encodeShareSecret` and `decodeShareSecret`, `openShare`, `takeLinkKey({ kind: "share" })`. No dependency, port, error or existing call changes.

- The derivation and the record builder are in `records/share.ts` too, since the vectors and tests need them. Nothing public reaches them until step 4. Both refuse a wiped key, half of 090-D; the other half, holding a copy across awaits, is `shareItem`'s.
- SP-27 stays deferred: its test file exists, but members can't create shares yet. Step 4 adds the server's view and removes the status.
- Eleven rules were broken one by one, each caught by a test.

**Steps 4 to 6, writers (2026-12-24).** `team.shareItem(itemId, shareId)`; `shareLinkKey` marked `@deprecated`, unchanged. The secret, the record and the link are made in one synchronous step from one copy of the team key, so nothing can wipe a key halfway (090-D closed). SP-27 is no longer deferred. Eight more rules were broken one by one, each caught.

**Release order.** The readers go out first (1.2.0). The writers' branch merges only after that, and ships in the next minor. Writing `shareItem` changed nothing in the format; its review did (below).

[Review 091](../reviews/091-change-share-item.md) (`change`): a missed wipe and two texts, fixed.

**The share binds the item's manifest (2026-12-24).** [Review 092](../reviews/092-adversarial-link-shares.md) (`adversarial`) found that someone who opened one link could, with the server, show forged content to people using another. The user chose to close it before 1.2.0. `share.v1.json` was regenerated, with more refused cases: no release contains it. [Review 093](../reviews/093-change-share-binds-manifest.md) (`change`): one text.

**Release of the writers (2026-12-24).** doconvoy's link page runs 1.2.0 in production, so 1.3.0 can create links. Rebased on 1.2.0; the format and every vector are unchanged. Left for doconvoy: creating, listing and revoking links, and an off switch for each item's older link.

Plan 047 also planned to use D-71 and prefix `"2"`: it takes the next free ones.
