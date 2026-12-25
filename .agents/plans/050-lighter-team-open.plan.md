# Plan 050: opening a team downloads each record once

Status: asked for by the user (2026-12-25: every optimisation in the library, then one release), done. Finding B of [review 096](../reviews/096-integration-cost.md). Spec: D-74, §3.8, §5.8, §6.1.

## Change

The vault and a receiver verify the chain first, then check the account's bundles against the member keys list that check already read. A re-key does the same, and numbers its new keys from that list.

| Requests, all sequential | Before | After |
| --- | --- | --- |
| Export a team's keys, floor at the tip | 4 | 3 |
| Open the transfer in the page | 3 | 2 |
| `secureAccount`, 1 / 5 / 20 new teams | 15 / 39 / 129 | 13 / 29 / 89 |

- **Delta:** one helper (`checkedBundles`) replaces two copies of the check; two requests fewer per open; one fallback, already the rule of `warnings()` (plan 046).
- **Budget:** small. No state, duty, port or error.
- **Product cost:** integrators none; users faster opens; reach better on slow networks; API unchanged.

## Change review

Same session, no fresh-context reviewer.

- **What is used before the check:** only the bundle's floor, as a root of the chain. The wrap (under the account key) or the transfer authenticates it, not the published record.
- **The server** gains nothing: it served both copies, and each is compared with the keys the bundle holds. It loses a way to answer the two reads differently.
- **Order:** the list is read after the chain, as before. A test fixes it, since reading both at once looks like an easy win and isn't safe.
- **Key lifetime:** the opened keys are wiped on every failure, now also when the store fails while the page loads the chain, and after a re-key.
- **The fallback** picks between two answers of the same server, checked the same way (review 087).

Mutations, each caught: no comparison with the published keys, the list read before the chain, the first of two listed records taken, no fallback, no wipe when the page's open fails.
