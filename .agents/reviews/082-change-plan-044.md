# Review 082: change, plan 044's formal models

Mode: `change`, in this session. Scope: `formal/invite.spthy` (`722c1fd`) and `formal/own-rekey.spthy` (`28288fe`), their `expected.json` entries, `formal/README.md` and the audit brief's area 10 (`9ad4777`), against the protocol at `9ad4777` (§3.5, §4.2, §6.4, §6.8, §6.9, D-47, D-68, SP-23, SP-24). Read only: throwaway lemmas run on copies in the scratchpad, nothing in `formal/` changed.

## Checked

- **Baseline:** `npm run check:spec` passes. Plan 044's full `npm run check:formal` run (2026-11-28): six models, every lemma as expected, every mutation caught, about 7.5 minutes.
- **Each lemma → the protocol step and property it stands for:**

| Model | Lemma | Protocol, property | Delivered by | Status |
| --- | --- | --- | --- | --- |
| invite | `proven_keys_come_from_the_link` | §4.2, §6.9, SP-24, 047 B | The ticket check and the invite signature in `Read_proof`; `MUT_NO_TICKET_CHECK` breaks it | Holds |
| invite | `bound_invite_proves_only_its_account` | §3.5, review 052 B | The restriction `BoundTicket` alone: it verifies with the ticket check removed | **Restates its restriction (A)** |
| invite | `attack_TH43_link_holder`, `attack_TH04_server_delivered` | TH-43, TH-04, accepted | Traces | Holds |
| own-rekey | `own_approval_needs_the_vault_and_the_phrase` | §6.9, D-47, SP-23, 063 A | The proof premise; `MUT_OWN_NO_PROOF` breaks it. The `!Bundle` premise isn't needed for it | Holds for the phrase; the vault half is assumed (B) |
| own-rekey | `own_approval_only_the_newest_bundle` | D-47, 061 A | The restriction `NewestBundle`, in one step | **Restates its restriction (B)** |
| own-rekey | `attack_065A_pending_copy` | TH-13, 065 A, accepted | A trace; the copy plays no part in it (C) | Holds |

- **The code behind the invite abstraction:** `ticketSigner` (`src/records/member-keys.ts:82-96`) verifies the ticket with the account inside the signed fields, then unbound; the binding is never read from an unsigned field. The model's `b` in the served record, checked by the ticket signature, matches.
- **Freshness (042 D), a third formulation:** split into the two cases the bound of three versions leaves (version 1 held after a later one; version 2 held after version 3), each with no induction. Neither terminated: the first ran 11 minutes, the second 180 s. Plan 044's note stands; nothing new to accept.
- **Abstractions weighed:** one owner, never replaced (D-68's "an invite stops proving once its owner re-keys or leaves" uncovered, stated); versions bounded at three (the bound is where 065 A and 061 A play out, so no known case is hidden); the anchor's chain check left to `chain.spthy` (right: the joiner's side is proven there). Each is in the README and area 10.

Not checked: the Tamarin source for identity loops in the other models (unchanged since review 081).

## Findings

### A. The bound-invite lemma doesn't test the ticket's binding

- **Kind:** overclaim (model). **Severity:** low: the guarantee holds, shown below; only the lemma meant to show it doesn't.
- **Where:** `formal/invite.spthy`, `bound_invite_proves_only_its_account` and `BoundTicket`; `formal/README.md`, the invite table.
- **Evidence (reproduced):** with `-DMUT_NO_TICKET_CHECK` the lemma still verifies (4 steps): it follows from the restriction, which compares the read's `b` with the account, whatever the ticket signed. What 052 B relies on is that a leaked bound link can't be presented as unbound or as bound to another account, which only the ticket's signature stops. A throwaway lemma states it:

  ```
  lemma binding_read_is_the_signed_one:
    "All t a k ipk b #i. ReadAsProven(t, a, k, ipk, b) @ #i
       ==> (Ex seed #j. ipk = pk(seed) & Invite(t, seed, b) @ #j) | (Ex #r. RevealOwner(t) @ #r)"
  ```

  Verified in 30 steps; falsified under `MUT_NO_TICKET_CHECK` (7 steps).
- **Disposition:** fix, in the model. Add `binding_read_is_the_signed_one` with its `expected.json` entry, and name it as a second lemma `MUT_NO_TICKET_CHECK` breaks (or give it its own mutation entry). Keep `bound_invite_proves_only_its_account`, described in the README as the code's comparison restated. **Budget:** Free (test assets). Edit only.

### B. The vault half of D-47 is assumed, not derived

- **Kind:** overclaim (README). **Severity:** low.
- **Where:** `formal/own-rekey.spthy`, `NewestBundle`, `own_approval_only_the_newest_bundle`; `formal/README.md`, "What it shows"; audit brief area 10.
- **Evidence (read):** `OwnApproved` and `OwnFrom` are emitted by the same rule, so `own_approval_only_the_newest_bundle` is `NewestBundle` restated; `MUT_OWN_ANY_BUNDLE` drops the restriction it restates. `own_approval_needs_the_vault_and_the_phrase` holds through the proof alone: `UserProved` is emitted wherever an honest proof is made, so removing the `!Bundle` premise wouldn't break it. The README says each check "is needed", which the model shows for the proof only. The vault's comparison is the code's (`test/security/secure-account.test.ts`, the 061 A and 063 A cases).
- **Disposition:** correct the text: the proof's necessity is derived; the newest-bundle check is a modelled assumption, tested in `secure-account.test.ts`. Edit only.

### C. `Copy_bundle` gives the attacker nothing

- **Kind:** stale text (model comment, README). **Severity:** low.
- **Where:** `formal/own-rekey.spthy`, `Copy_bundle` and `attack_065A_pending_copy`; the README's abstractions.
- **Evidence (read):** the rule has no conclusion, and every proof is published when made (`!Proof`, `Out`). The 065 A trace needs only a replaced, proven bundle served by the server; `Copied` marks the step without enabling it. The README says a device thief "may copy" a bundle, as if the copy were what lets it come back.
- **Disposition:** correct the text: the copy is a marker; the model publishes every proven re-key when made, which over-approximates a thief keeping a pending one. Edit only.

### D. The audit brief's areas 5 and 9 weren't updated

- **Kind:** stale text. **Severity:** low.
- **Where:** `.agents/reviews/audit-brief.md`, areas 5 and 9; plan 044's Docs section named them.
- **Evidence (read):** area 5 still says "the recovery model covers the proof but not freshness" without `own-rekey.spthy`; area 9 lists links delivered outside the server without noting `invite.spthy` models it as an assumption (`Deliver_by_owner_*`).
- **Disposition:** correct the text (done in this review's commit, as the skill's step 9 asks).

## Edit only

A (model, Free), B, C, and D (done here).

## Resolution

A to C fixed in the same branch: `binding_read_is_the_signed_one` in `invite.spthy` with a mutation of its own, `MUT_BINDING_UNSIGNED` (the ticket verifies, but the binding is read from the record), which falsifies it in 8 steps; `MUT_NO_TICKET_CHECK` falsifies it too. The model's comments and the README now say which checks are derived and which are assumed, and that `Copy_bundle` is a marker. Tamarin's preprocessor rejects an `#ifdef` nested in a skipped branch, so the three `Read_proof` variants are flat blocks.

## Verdict

No protocol finding; nothing the action rule counts. The freeze count is unchanged.
