# Review 096: what the library costs an integration

Scope: requests, sequential trips and data per flow with suite `cc1`, on `2f032e8` (1.3.0). A cost review of the library and its ports, with no fresh-context reviewer. What it found in one integration is kept outside this repository.

**Answer.** The design is cheap where people spend their time: opening, writing and sharing an item is one small request or none. One thing in the library was worth fixing: an owner's quiet check downloaded a team's whole history (A). It is fixed by D-73 ([plan 049](../plans/049-quiet-owner-check.plan.md)). `RecordStore` should stay as it is.

**Since then:** a second saving, B, missed at first: an open fetched the account's own keys, then downloaded them again in the team's list. Fixed by D-74 ([plan 050](../plans/050-lighter-team-open.plan.md)). The tables show 1.3.0, before both fixes.

## Measured

Method: a throwaway script (deleted) ran real flows on the testing kit's store and counted each call and the JSON it returned. Cells are requests / KB received. **Every call in these team flows is sequential**, so requests are also round trips. KB is uncompressed JSON; `gzip` would cut it by about half. OPRF calls aren't counted.

### Team flows, by members × key versions

| Flow | 5 × 20 | 20 × 20 | 20 × 100 | 100 × 100 |
| --- | --- | --- | --- | --- |
| Open a team, in the vault | 4 / 5 | 4 / 16 | 4 / 16 | 4 / 75 |
| Open a team, split layout | 7 / 10 | 7 / 32 | 7 / 32 | 7 / 149 |
| Open, 19 or 99 versions behind | 5 / 45 | 5 / 143 | 5 / 701 | 5 / 3,264 |
| Ask whether a newer version exists | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 |
| **`reconcile` with nothing to do, new session (A)** | 2 / 42 | 2 / 135 | 2 / 694 | 2 / 3,230 |
| `reconcile` or overview, same session | 1 / 2 | 1 / 8 | 1 / 8 | 1 / 42 |
| Overview with one joiner waiting, new session | 2 / 44 | 2 / 136 | 2 / 695 | 2 / 3,232 |
| Join with an invite | 6 / 5 | 6 / 16 | 6 / 16 | 6 / 74 |
| Waiting joiner, each open | 8 / 52 | 8 / 160 | 8 / 719 | 8 / 3,340 |
| Approve one member | 4 / 11 | 4 / 33 | 4 / 33 | 4 / 151 |
| Rotate | 4 / 14 | 4 / 40 | 4 / 40 | 4 / 183 |
| Remove one member | 4 / 19 | 4 / 56 | 4 / 56 | 4 / 250 |
| Re-key one team with the phrase | 7 / 12 | 7 / 33 | 7 / 33 | 7 / 142 |
| Write an item; create an inbox | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 |
| Open an item at the current version; share it | 1 / 0.4 | 1 / 0.4 | 1 / 0.4 | 1 / 0.4 |
| Open an item from version 1, new session | 2 / 41 | 2 / 127 | 2 / 686 | 2 / 3,189 |
| Open 50 items | 50 / 22 | 50 / 22 | 50 / 22 | 50 / 22 |
| Open 50 submissions of one inbox | 50 / 17 | 50 / 17 | 50 / 17 | 50 / 17 |
| Open a share link; create an invite | 0 | 0 | 0 | 0 |

At 2 versions there is no history to speak of: `reconcile` costs 3 KB at 5 members, 9 at 20 and 42 at 100. The roster was full from the start, so a team that grew slowly has a smaller history than shown, very roughly half.

### Account flows, by number of teams

| Flow | 1 | 5 | 20 |
| --- | --- | --- | --- |
| Status | 4 (3 trips) | 4 | 4 |
| Unlock: device / phrase / PIN on a registered device | 2 / 2 / 3 | same | same |
| Change the PIN | 3 | 3 | 3 |
| Export a team's keys to a page | 4 / 2 KB | 4 / 3 KB | 4 / 9 KB |
| `warnings()` | 4 / 2 KB | 8 / 5 KB | 23 / 16 KB |
| Replace the phrase | 20 / 10 KB | 52 / 48 KB | 172 / 445 KB |
| `secureAccount` | 24 / 16 KB | 52 / 63 KB | 157 / 493 KB |

These accounts held one team more than the column says, because the script also measured `createTeam`.

## A. An owner's quiet `reconcile` reads the whole history

**Evidence, on 1.3.0.** `#snapshot` calls `#heldVersions()`, which calls `chainFrom(1)`, before it knows whether anything needs deciding ([owner.ts](../../src/team/owner.ts)). It then looks up older rosters for every account with published keys, former members included, though the overview shows only active accounts and current holders. The integration guide asks for `reconcile` at every owner session, so each one paid for it. Scope.md says `reconcile` is bounded by the roster; today that holds only after the session's first read.

Each approval, removal or re-key adds a version. A 20-member team approved one by one is therefore already at about 20 versions, and the cost never goes down.

**Fix.** Read down to version 1 only when an *active* account with published keys doesn't hold the current version, and look for older roster entries only for those accounts.

**Gain, measured on a throwaway copy:**

| Quiet `reconcile`, new session | Today | With the fix |
| --- | --- | --- |
| 5 × 20 | 2 requests, 42 KB | 1 request, 2 KB |
| 20 × 20 | 2 requests, 135 KB | 1 request, 8 KB |
| 100 × 100 | 2 requests, 3,230 KB | 1 request, 42 KB |

The read runs after the team opens, so it costs data and server work more than visible waiting.

**Security.** What stays:

- Every approval, by hand or by `reconcile`, still checks the keys against the full history (`#reviewedKeys`), so retired keys are still never approved (SP-12, reviews 057 A and 061 B).
- Current holders are still checked against the keys the roster pins (SP-23).
- An active account without the current version still triggers the full read, so `outdated` is still told from `awaiting-approval`.

What is lost is early detection. A server hiding a former member's newer keys is no longer noticed while nobody asks to let that account back in. It gains no access: the check runs as soon as the account is active again, or at any approval. The same holds if a current holder's roster entry names older keys than an earlier roster did, which takes a dishonest owner (TH-17). Touches SP-12, SP-22, D-31, D-55.

**Checked.** The copy passes the unit, properties, security and compatibility projects (1,010 tests). That also means no existing test pinned the early detection. The change added its own: a quiet run reads no history, and re-admitting a former member whose newer keys are hidden still fails.

**Cost.** A few lines, one paragraph of protocol §6.9 and two lines of scope.md. No new state, port, duty or error. It narrows a rule from 061 B, so it needs a decision entry.

## Looked at and left alone

- **Loading the chain and the member keys in parallel** would save one trip per open, but **isn't safe**. The chain is read first so that every key it names is already published when the keys are listed. Reversed by timing, a re-key and its approval landing between the two reads would look like missing keys: a false `TRUST_FAILURE` that blocks the team ([chain.ts](../../src/team/chain.ts)).
- **The page repeating the vault's reads** in the split layout (3 of 7 requests). The page verifies the chain itself instead of trusting the vault's word (D-54). Keep it.
- **The inbox fetched again for each submission.** A cache would save about 0.3 KB each.
- **`warnings()` one team at a time.** Plan 046 already weighed this.
- **A device cache of the history.** New state for what A mostly solves.
- **`secureAccount` and replacing the phrase** list every team's wraps again for each team. B removes two requests per team; the rest stays. Both are rare and small at 1 to 5 teams, and their fresh reads belong to rules hardened by D-58 and reviews 059 C and 074 B.
- **A waiting joiner's open reads the history** to look for an older access. A page that polls should first ask for versions above the one it has: one request, and an approval is always a new version (D-37).

## Already fine

- **`RecordStore`.** Four methods, each used. `getAccountKeyVersion` guards against rollback, `toVersion` avoids re-reading the chain, and the commit rules carry the write-once guarantees. Nothing to merge or remove.
- **Everyday flows.** Items, shares, inboxes, unlock, and opening a team that is up to date.
- **Opening an old item** reads the history down to its version, once per session. The hash links need it.

## Post-quantum draft

Suite `cc1-xwing` (draft pull request, not touched) makes rosters larger, so A saves more there. Both change `src/team/owner.ts`, in different places: a trial merge of A's prototype had no conflict there. The draft uses D-72, so A is D-73.

## Not measured

- Real network time, a real browser and a real database.
- Teams at exactly 1 key version (2 was the smallest), and histories that grew member by member.
- Calls to the device's own IndexedDB.
