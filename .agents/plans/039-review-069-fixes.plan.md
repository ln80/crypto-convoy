# Plan 039: review 069's fixes

## Context

Review 069 (`adversarial`) found the account key wiped by `lock()` or a second unlock while a vault call uses it (A, high), a part stream started before `close()` decrypting under the wiped key (B), and small fixes and text (C). The user decided (2026-11-18): fix them all.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| 069-A: each vault call holds the account it took; `lock()` wipes it once no call holds it; a rotation adopts the new version only if the vault still holds the old one | Small | None in the protocol | None |
| 069-B: a part stream takes its own key copy before it waits for the source | Small | None | None |
| 069-C: a closed session throws; `leaveTeam` with no wrap that opens is `NOT_GRANTED`; text | Small (availability) and free | None | None |

## Design

- **A:** `Vault.#hold` and `#release` count the calls holding each open account; `lock()` and `#open()` wipe the account only when no call holds it, else the last `#release` does. `rotate` and `secureAccount` hold the new account too and `#replace` it into the vault only if the vault still holds the one they started from: locked meanwhile, it stays locked (§12, `using.md`). SP-01.
- **B:** `partStream` calls the stream opener before awaiting the source; the opener (`withKeyCopy`) copies the item or content key synchronously and wipes the copy when the stream ends (`using.md`). SP-01, SP-18.
- **C:** `TeamSession.close()` marks the session closed: every later call throws a plain `Error`, as a locked vault's; reloads only forget keys. `leaveTeam` refuses before deleting anything when no wrap opens (§12). Text: D-58 and TH-46 (an unknown-version account wrap, accepted), §9's `UNSUPPORTED_VERSION` row, the integration guide (re-key with `oldPhrase` after a PIN setup), `using.md` (a vault at a retired version, `close()`, `lock()`).

## Tests

- `server-view.test.ts`: `lock()` at every depth of `createTeam` and `rotate`, a second unlock at every depth before `createTeam`: no wrap opens under zeros, a rotation locked under stays locked and re-wraps the teams (A); a server stream under zeros after `close()` yields nothing, the real one reads in full (B); a closed session stays closed (C).
- `owner-continuity.test.ts`: `leaveTeam` with every wrap hidden is `NOT_GRANTED`, the anchors kept (C).
- Mutations: five, each restored, each caught.

## Design review

[Review 069](../reviews/069-adversarial.md).

## Execution notes

- The first sweep alternated `lock()` and a second unlock per depth and missed the `lock()` mutation: the depth that hits the window got the unlock. The sweep now runs `lock()` at every depth, and the unlock in a loop of its own.
- **Change review:** [070](../reviews/070-change-review-069-fixes.md).
