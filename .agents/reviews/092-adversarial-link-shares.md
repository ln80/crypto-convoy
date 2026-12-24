# Review 092: adversarial, link shares (D-71, plan 048)

Mode: `adversarial`, limited to link shares: this session, and one fresh-context reviewer given `docs/`, `src/` and `test/` in a copy, without the plans, the reviews or the ledger (comments in the code still cite some). Scope: the readers merged at `7737203`, and `shareItem` on `72ec961` with 092-A fixed.

**Answer.** No attack one actor can do alone, and no reader bug. One attack by two actors, already documented, can be closed in the format, but only before the readers are released. The user decided to close it (092-B), before 1.2.0.

A, C and E are fixed with the writer, `shareItem`, on its own branch; B, D, F and G with the readers.

## Findings

| Id | Kind | Severity | Actors | Disposition | Evidence |
| --- | --- | --- | --- | --- | --- |
| A | Spec gap | — | — | **Fixed.** `shareItem` derived the secret with the library's current suite. A later suite with another hash would have shown another link for the same share, which doesn't open its stored record. Now the item's suite, stated in §4.12. `cc1` values are unchanged | Reproduced: the test failed before the fix |
| B | Combined attack | Medium | A10 (opened any link of the item) with A2 | **Fixed** (user's decision, 2026-12-24). See below | Reproduced |
| C | Spec gap | Low | A1 or A11, then a leaked link | **Fixed (edit).** The guide didn't say to keep the `share` record out of lists and caches, nor that the server itself refuses a record for a revoked share. SP-27's second limit covered it in principle | Read |
| D | Spec → code | Low | — | **Fixed (edit).** The code and the vectors refuse a wrapped key above 48 bytes with `MALFORMED_RECORD`; §4.12 didn't say so | Read |
| E | Stale text | — | — | **Fixed (edit).** A second `takeLinkKey` call returns `null`; `shareItem`'s comment missed two errors | Reproduced, read |
| F | Hardening | — | — | **Fixed.** No test noticed when the wipe of a wrapped key of the wrong length was removed | Mutation, by the reviewer |
| G | Hardening | Low | — | **Fixed.** Vectors added: unknown or missing field, `v` 2, unknown suite, wrong type, short nonce, non-canonical base64url, another item's record under these ids. The code refuses these through shared parsers with their own tests. The unreleased file was regenerated once, with B | Read |

Dropped: `openShare` decodes the link after the records, which only decides the error when two inputs are wrong; a mistyped `kind` fails closed; a record object with a throwing getter, or `takeLinkKey` without a `history`, throws a `TypeError`: only the integration's own code can cause either.

## 092-B: a share doesn't say which content it opens

Every link of an item gives its holder the item key. With whoever serves the records, that holder can write a new manifest and parts under this key, and show them to people using another link. Members refuse them, since the team key's wrap covers the manifest (§4.7). Link holders can't tell. §7.3 and TH-23 say so. Review 089 I accepted it as a text correction, without asking whether the record could prevent it.

**Fix.** Add `BLAKE2b-256(wrappedManifest)` to the associated data of `share-item-key`, as `item-key` already does. The forger would then need the other link's secret. Tried in a prototype: the forged item is refused with `DECRYPTION_FAILED`, and genuine shares open.

**Class: small.** One field in one context. No state, duty, fallback, API or user-visible failure. An `item` record is write-once, so a share never goes stale. It regenerates `share.v1.json`, which no release contains.

**What stays:** links of the older form; a holder of the item's team key version with the server (TH-50); a streamed read of forged parts, which fails only at its end (SP-18).

**Decision: do it.** The action rule permits a small fix here without requiring it. One link by email and one embedded in someone else's site is the case D-71 is for, and after the release the same fix costs a new record version.

## Checked and sound

Server redirects with the fragment kept; a value of one kind given to another route; the server alone; a removed member; a member uploading a wrong record (availability only); key derivation and domain separation; one encoding per value; the §8 order; wipes; the generator's independence from the library.

## Not covered

A real browser, DoConvoy, streaming internals, a formal model, a human cryptographer.
