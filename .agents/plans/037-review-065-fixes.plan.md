# Plan 037: review 065's fixes

## Context

Review 065 (`adversarial`) found a combined attack on a wrong premise (A, a decision), a small fix (B), an availability fix (C) and text (D). The user decided (2026-11-18): **option 1 for 065-A**, `secureAccount` re-wraps only the bundles up to the one a roster holds; fix the rest.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 065-A: `secureAccount`'s rotation re-wraps, per team, only bundles up to the one the verified tip's roster holds | Medium | A chain load per team inside the rotation; a team whose chain fails is re-wrapped as before and fails its re-key | None |
| 065-B: a streamed part never starts once its draft is closed | Small | One check | None |
| 065-C: `leaveTeam` reads the bundles once | Small (availability) | None | None |
| 065-D: text | Free | SP-06, TH-05, TH-13, SP-22, `using.md`, integration guide | None |

## Design

- **A:** `rotateAccount` takes, from `secureAccount` only, a per-team limit computed over the rotation's own listing: the chain verified from the roots `rekeyTeam` uses (the newest opened bundle's floor and the vault anchor, or the owner's anchor given for the team), and the account's `memberKeysVersion` in the tip's roster. Bundles above it are pending re-keys the re-key supersedes: not re-wrapped. No roster entry, or a chain that fails: everything is re-wrapped, as before; such a team fails its re-key and is retried (§5.11 step 3). `rotate` re-wraps everything, as before (§5.7). Accepted: a script in a session copying a pending proven bundle, with the server hiding the re-key that remedies it (TH-13, SP-22's Limit). §5.11 step 1, D-47, TH-12. SP-11, SP-22.
- **B:** the stream generator checks that the draft is open before it reads the key; `discard()` during a stream wipes as now, and a stream not started then throws (§7.1, SP-18).
- **C:** `currentOwners` takes the bundles `leaveTeam` opened once (§5.9's leave rule, D-65).
- **D:** SP-06 and TH-05 name a refused stale write; TH-13 and SP-22 the session variant; the integration guide answers `rekey-needed` with the phrase, a garbled recovery wrap with the PIN repair, and names stream buffers; `using.md` names a lost seal response and `TeamSession.close()`.

## Tests

- `secure-account.test.ts`: a proven re-key copied while pending, the new keys hidden after `secureAccount`: `reconcile` approves nothing of it, the copied keys open no new version; a member's copy likewise (A).
- `server-view.test.ts`: discard before a stream is read: the stream throws, nothing is encrypted under a zero key (B).
- `member-removal.test.ts` or the leave tests: wraps hidden from the first listing only don't let a listed owner leave (C).
- Mutations: each fix reverted, its test failing.

## Design review

[Review 065](../reviews/065-adversarial.md).

## Execution notes

- The member variant isn't closed by the re-wrap limit: an owner's `reconcile` approves the member's copied pending re-key when the server lists it as newest. What changes is that the member's securing device no longer holds it, so it isn't `ready` until its own re-key is approved; SP-22's Limit, TH-13 and the integration guide state it.
- A wrap planted above the roster's version (TH-20, `record-archive.test.ts`) is no longer re-wrapped, so `secureAccount` now re-keys that team instead of failing it; the test expects that.
- Mutations: five, each restored, each caught (the limit twice, the roster lookup, the stream check, the single listing).
- **Change review:** [066](../reviews/066-change-review-065-fixes.md).
