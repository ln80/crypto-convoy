# Review 085: design, `unlockWithPhrase` (D-70)

Mode: `design`, one fresh-context reviewer given only `docs/`, `src/`, `test/` and the proposal, at `21314c1` plus the uncommitted D-70 edits. Read only. The proposal answers a product need, not a finding: doconvoy's offline reader of an owner's encrypted export (doconvoy spec 028).

Proposal: a vault operation that opens the recovery wrap with the phrase like `recover`, then stops: no device registration, no PIN, nothing written to the key store.

## What it adds

- **Inputs:** the phrase, and the store's current account key version and recovery wrap: chosen by whoever produced or holds the records, as a server would.
- **State:** a vault unlocked with no device. The local account key version advances, as for any unlock.
- **Fallbacks:** none. **API:** one method. **Duties:** an integration that hands out records to read offline says what D-70's Consequence lists.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Missing threat | Medium | Whoever holds the exported records (A1, A2, A7) | Accepted and documented: offline there is no write-once content store, so a submission can be replaced under its id by anyone holding the inbox public key (D-69); attribution is the integration's metadata | D-70 Consequence, `using.md` |
| B | Missing threat | Medium | A8 with an old copy | Accepted and documented: records handed out open with the phrase of their time; after replacing a leaked phrase (D-45) the user deletes earlier copies | D-70 Consequence |
| C | Overclaim | Low | Holder of the records | Text: "same checks (SP-07)" did nothing with fresh local stores; now stated as a device with no stored state (SP-19 Limit), team chain included (TH-05) | §5.4, D-70 |
| D | Spec gap | Low | — | Text: with persisted local stores an older export is refused (`STALE_VERSION`, `rollback`) and the stores advance | D-70 Consequence |
| E | Product | Low | Holder of the records | Text: warnings naming an online remedy can't be acted on offline; a reader need not show them | D-70 |
| F | Simplification | — | — | Taken: one phrase path in §5.4 (`recover` = `unlockWithPhrase`, then register and set a PIN); no `commit` duty (a refused floor write doesn't stop `openTeam`); SP-19's test text scoped to the unlock | §5.4, `using.md`, SP-19 |

Nothing at High or Critical: skipping registration and the PIN removes nothing a property relies on (SP-19 and TH-11 cite no detection by registration; §5.5 lists devices for display only); TH-41 is unchanged, the recovery signing key is wiped before any re-key could use it.

Budget: **small**. One method; no record, label, error, vector or remembered state. Product cost: integrators, none unless they hand out records offline; users, none; reach, unchanged; API, additive.

Not covered: items and link shares inside an export; the formal models.
