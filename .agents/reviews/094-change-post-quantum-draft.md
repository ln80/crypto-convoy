# Review 094: change, the post-quantum draft spec (D-72, plan 047)

Mode: `change`, by the session that wrote the spec; no fresh-context reviewer (review 088 had one for the design). Scope: protocol §15, D-72, SP-28, TH-32, the key hierarchy entry. Read only: no code of the suite exists, so nothing was reproduced by running it.

## Checked

- **Plan 047 against §15:** each rule and each fix of review 088 has its place. A, E, H: SP-28 Limits and §15.5. B: §15.2 server rule. C, F, G, I: §15.2 and §15.3. D: SP-28 Limits. J: §15.1 labels. K: §15.4. M: §15.2 publishing.
- **Released sections:** no rule of §1 to §13 changed. The §1 table has three draft labels; no released code uses them.
- **Rotation, joining, re-keying, leaving, `secureAccount`, transfers:** followed step by step for a team that switches and one that already has.

## Findings

| Id | Kind | Severity | Disposition | Where |
| --- | --- | --- | --- | --- |
| A | Hardening | — | **Fixed (edit).** A wiped `signingSeed` would give an X-Wing key anyone can compute (the class of 067 B): the derivation refuses it. A test is in plan step 7 | §15.2 |
| B | Spec gap | — | **Fixed (edit).** In a split layout, nothing said which context has the setting | §15.6 |
| C | Spec gap | — | **Fixed while writing.** The plan left three errors open: approving keys with no `member-kem` (`MALFORMED_RECORD`), a submission whose suite isn't its inbox's (`context_mismatch`), a `"3"` link with no public key (`MALFORMED_RECORD`) | §15.3, §15.4 |

Not covered: an adversarial reading, the vectors, the models. Same author as the spec: a fresh reviewer is owed before the freeze.
