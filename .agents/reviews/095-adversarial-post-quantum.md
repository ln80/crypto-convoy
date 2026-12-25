# Review 095: adversarial, the post-quantum draft (D-72, plan 047 step 8)

Mode: `adversarial`. Two fresh-context reviewers, given `docs/`, `src/` and `test/` only: one on the protocol, one on the implementation; this session merged their candidates with its own. Scope: protocol §15 and the code of plan 047 steps 3 to 7, at `c3018fe`. The fixes were made right after, in step 8's commit.

**Result:** nobody alone reads content or gets a key. One actor alone, a stolen owner key, could block honest rotations (A, fixed). One confidentiality limit wasn't written down (B, accepted).

## Checked

- **Forgeability:** four rows added to the [table](forgeability.md): the `member-kem` list, the suite of a version, the inbox key hash, the served inbox key.
- **Protocol:** confusion between suites, the never-back rule, what a `member-kem` binds, the derivation from the signing seed, hashed seals in the signed payload, inbox hash links, seal framing, a `cc1` team with the setting off.
- **Implementation:** split layouts with the setting on one side, refused writes, two owners racing, joining and `secureAccount` around a switch, keys used after `lock()` or `close()`.
- **Tests:** rules removed or altered one at a time. About 20 changes went unnoticed (H).

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Hardening | Low (availability) | A6 | **Fixed**, small | `member-custody.ts`, §15.2, §15.3 |
| B | Overclaim | Medium | A2, with a quantum computer later | **Accepted**, text corrected | SP-28 Limits |
| C | Missing threat | Low (availability) | A7 with A11, or A9 | **Accepted**, documented | TH-13, §15.3 |
| D | Overclaim | Low (availability) | A11 | **Accepted**, text corrected | SP-28 Limits, §15.2 |
| E | Spec → code | Low (availability) | A2 | **Fixed**, small | `owner.ts` (`reconcile`) |
| F | Spec → code | Low | A2 | **Fixed**, small | `owner.ts` (`approve`) |
| G | Spec gap | Low (availability) | None | **Fixed (edit)** | §15.3 |
| H | Hardening | — | None | **Fixed**, tests | See below |
| I | Hardening | — | None | **Fixed**, small | `member-custody.ts` |

**A. A stolen owner key switches a team while a member has no `member-kem`.** The thief signs a `cc1-xwing` version whose entry for that member is sealed to a key nobody holds. The member can't open the team; every honest rotation keeping them, the one removing the thief included, failed with `TRUST_FAILURE`; and the member's vault never published a key for keys already in a switched version. The only way out was to drop the member too. In `cc1` the next honest rotation repairs a bad seal. Fix: the vault publishes for the held keys in a switched team too, also when its own entry doesn't open. Reproduced; the test is kept.

**B. An item written during the switch can be opened from its refused `cc1` write.** A session still on the `cc1` version writes; the server refuses the write, as the team has switched; the retry stores the item under the new version with the same item key. Whoever recorded the refused record and later breaks X25519 opens the stored item. Accepted: the window closes once that device has seen the switch, and a server that keeps a device behind can already collect its `cc1` writes (TH-05). It is SP-06's "Writes refused as stale" with another reader. A new item key would mean encrypting and uploading every part again. Reproduced; the test is kept as the Limit's.

**C. A thief's `member-kem` for copied keys.** With a member's copied keys and session, before the member's client has published, a thief publishes a validly signed key of their own. After the switch the member can't open the team until they re-key. The thief reads nothing they couldn't already. Reported as `foreign-member-keys` with the setting on. Accepted: availability only, and repaired by the usual answer to copied keys. Reproduced; the test is kept.

**D. Someone with only the session writes an invalid `member-kem` first.** It delays the switch, or the approval of a pending re-key, until new member keys. With the setting off, `warnings()` says nothing. Already in §15.2 for keys not created yet; the Limit named only the server. Accepted: availability only.

**E. An approval dropped without a report.** When the server hides a re-key's `member-kem` between the plan and the rotation, `reconcile` dropped the approval, but `needsHuman` didn't name it, as §15.3 requires. Reproduced.

**F. Wrong error for hidden held keys.** `approve` with the keys an account already holds gave `MALFORMED_RECORD` and left the session usable; §15.3 says `TRUST_FAILURE`, as `rotate` does. Nothing was written. Reproduced.

**G. A switched team can't outgrow the record limit.** §15.3 didn't say what happens then, or that a team between 200 members and the byte limit still switches. Read, not reproduced at that size.

**H. Untested rules.** Who publishes and when (setting off, exports, held and newest keys, a lost race), the size check in the plan and the rotation, held keys deciding the switch, the overview's list, an invalid record beside a valid one, a record of an unknown suite, the setting's type, the wipes, and `openInboxKey`'s comparison with the public key, which `cc1` has too. Each has a test now, and each change was repeated and caught. One is left out as equivalent: the size check in `encapsulate`, since libsodium should refuse the size itself. A key-lifetime sweep also covers publishing in a `cc1` team.

**I. A wiped key hidden as a store failure.** The `member-kem` was built inside the store call, so the error for a wiped key was ignored as a failed write. Built outside it now. Read.

## Budget

Every fix is small: no new state, fallback, duty, public method or warning. **Integrators:** turn `postQuantum` on for every client once teams have switched, so that wrong keys are reported. **Users:** nothing new.

## Not covered

- X-Wing and ML-KEM inside libsodium, side channels, and the derivation of the X-Wing secret from the signing seed, which a cryptographer should read.
- Real browsers and phones, and performance near 200 members.
- A, B and C in the formal model: it has no refused writes and no availability lemma.
- A reader doesn't check that an inbox is in its version's suite. No gain found beyond TH-50.
