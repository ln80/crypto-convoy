# Plan 044: model D-68's invite proof and owners' own re-keys

Status: executed (2026-11-28).

## Context

Review 081 re-ran every formal model (all as expected) and found two mechanisms added since plan 027 that no model covers, both in the areas the audit brief ranks among the most consequential:

- **081-A:** D-68's invite proof, the owner's side. An owner approves a joiner's keys as invite-proven because an invite key, vouched for by an owner's ticket, signed them; bound invites (review 052 B) tie the ticket to the invitee's account. The mechanism closed a one-actor finding (047 B: the server substitutes a joiner's keys). `chain.spthy` models only the joiner's side.
- **081-B:** owners' own re-keys (D-47). An owner's `reconcile` approves the caller's own re-key when it is the newest bundle the session holds and proven by the recovery key of the keys held (reviews 061 A, 063 A). Four adversarial rounds found something here; `recovery.spthy` leaves it out, and the freshness gap of review 042 D is still open.

Model work only: no protocol, spec or code change. A lemma that fails would be a protocol finding, handled by its own plan.

## Gate

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| A new model, `formal/invite.spthy` | Free | Test assets only | None |
| `recovery.spthy` extended with owners' own approvals and key versions | Free | Test assets only | None |
| `expected.json`, `formal/README.md`, the audit brief | Free | — | None |

- **Runtime:** `check:formal` is already about 17 minutes on an Intel Mac. The invite proof goes in its own small model, not in `chain.spthy`, whose search already takes 3 minutes.

## Design

### `formal/invite.spthy` (§3.5, §4.2, §6.4, §6.9, D-68, SP-24)

- **Roles:**
  - an owner, with a signing key;
  - `CreateInvite`: a fresh invite seed and its key pair, and a ticket signed by the owner over `<team, invite public key>`, or `<team, invite public key, invitee>` for a bound invite. The invite (seed and ticket) goes out on a channel;
  - a joiner: `Join` takes an invite, publishes member keys for its account, and signs them with the invite key;
  - the owner's overview: `ReadProof` accepts keys as invite-proven when the ticket verifies under an owner's key and the invite key signed exactly those keys and that account. For a bound ticket, the account must be the invitee.
- **The attacker:**
  - controls the server, so it publishes any member keys under any account and serves any record;
  - reads the invite only where the model says the link leaked;
  - **`Deliver_by_owner`:** an authentic, secret channel to the invitee (the integration's duty: links delivered outside the server);
  - **`Deliver_by_server`:** the attacker reads the link (TH-04, TH-43).
- **Reveals:** an owner signing key (TH-17); a link (a removed member or a turned-down invitee keeping it, TH-43).
- **Lemmas:**
  - `executable`: an owner-delivered invite yields keys read as proven.
  - `proven_keys_come_from_the_link`: keys read as invite-proven for an account were signed by someone who held that invite's seed, unless the owner key was stolen. That holder is the invitee when the link was delivered by the owner and never revealed. This is SP-24's owner side, and 047 B: the server alone substitutes no joiner's keys.
  - `bound_invite_proves_only_its_account`: a bound invite's proof counts only for the invitee's account, even when the link leaked.
  - `attack_TH43_link_holder`: accepted. Someone holding an unbound link proves keys under its own account.
  - `attack_TH04_server_delivered`: accepted. With `Deliver_by_server`, the server proves keys of its own for the joiner's account, unbound.
- **Mutations:**
  - `MUT_NO_TICKET_CHECK` (the proof reads without checking the ticket) breaks `proven_keys_come_from_the_link`;
  - `MUT_UNBOUND_READ` (the bound check skipped) breaks `bound_invite_proves_only_its_account`.
- **Abstractions:**
  - ideal signatures;
  - one owner per team, never replaced (an invite stops proving once its owner re-keys or leaves, D-68: that rule needs owner changes, so it is stated as not covered);
  - the chain check of the anchor is `chain.spthy`'s (`anchored_join_holds_the_real_version`), not repeated;
  - approval stays a human's step (D-31): the lemmas are about what reads as proven, which is what the human relies on.

### `recovery.spthy` extended (§6.8, §6.9, D-47)

- **Versions:**
  - member keys gain a version, modelled as a linear `Newest(account, keys)` fact the vault holds and replaces on each re-key it makes;
  - the server's store keeps every published record;
  - a `Pending` copy: a device thief (A7, A9) can copy any bundle the vault holds, and keep it.
- **Owners' own approval** (`Own_reconcile_approves`):
  - approves keys alone when the vault's `Newest` is exactly those keys, and their recovery signature verifies against the recovery key of the keys held;
  - the server may hide newer published records (it serves any subset).
- **Lemmas:**
  - `own_approval_needs_the_vault_and_the_phrase`: keys an owner's own `reconcile` approves were made by this vault with the phrase, unless the phrase leaked or the stored key was rewritten (D-47, SP-23);
  - `attack_065A_pending_copy`: accepted, review 065 A. A proven re-key copied while pending is approved for another owner's account when the server hides the newer one. A trace, as the threat model accepts.
  - `no_earlier_proof_approved_again`: freshness, review 042 D's gap. Once keys of a version are held, `reconcile` never approves keys of an earlier version, however they are proven. Versions are ordered by the vault's `Newest` chain, and the record's own version, never by the server's order.
- **Mutations:**
  - `MUT_OWN_ANY_BUNDLE` (an older bundle the session holds counts, as before review 061 A) breaks `own_approval_needs_the_vault_and_the_phrase`;
  - `MUT_NO_VERSION_CHECK` (`reconcile` approves any proven record) breaks `no_earlier_proof_approved_again`.
- **Abstraction kept:** the recovery wrap's stored key, a store of every key written (`Rewrite_stored_key`), as today.

### Docs

- `formal/README.md`: the new model's tables, abstractions, results, and what it doesn't cover; the extended recovery tables.
- `expected.json`.
- The audit brief's area 10, and areas 5 (recovery) and 9 (integration duties: links delivered outside the server, now a modelled assumption).

## Steps

One commit each.

1. `invite.spthy` and its `expected.json` entries; `check:formal` on it alone, then in full.
2. `recovery.spthy`'s extension and its entries.
3. The README, the audit brief and the ledger (081-A and B), with the run's results and times.

## Tests

- `npm run check:formal`: every lemma as expected, every mutation breaking only its lemma, in the container.
- **A lemma that is falsified unexpectedly is a finding, not a model fix:** the trace is reproduced against the code (a throwaway test in `test/security/`), rated, and goes to a review and a plan of its own before the model is changed to match.
- **The time added stays under about 5 minutes:** each lemma's search bounded as `chain.spthy`'s are (BFS for existence lemmas, `[reuse]` helpers).

## Reviews

- **Change review:** review 082 (`change`) after execution: each lemma traced to its protocol step and property, each abstraction weighed against what it hides, as review 042 did for plan 027.
- **No design review:** the plan changes no protocol, spec or code, and adds no input.
- **Freeze count:** unaffected unless a lemma fails (above).

## Execution notes

- **Step 1** (`722c1fd`): `formal/invite.spthy` as designed.
  - All five lemmas as expected in 37 s; `MUT_NO_TICKET_CHECK` and `MUT_UNBOUND_READ` each break their lemma in about 4 s.
  - The bound check is a restriction on what the owner's client reads (`BoundTicket`), so `bound_invite_proves_only_its_account` follows from it in 4 steps; the mutation shows it is the check doing the work.
- **Step 2** (`28288fe`).
  - **Deviation:** a new model, `formal/own-rekey.spthy`, instead of extending `recovery.spthy`. Versions need the held keys as a linear fact, which would have changed `recovery.spthy`'s proven lemmas and search; `recovery.spthy` is untouched.
  - **First version:** every lemma but `executable` timed out (150 s each), even `phrase_key_secret`. Two causes, fixed in turn:
    1. **Identity loops on the vault's newest bundle:** `Copy_bundle` and `Own_reconcile_approves` consumed and re-produced it unchanged. The bundles are now a persistent record, and "the newest" is the restriction `NewestBundle` on the vault's history.
    2. **The unbounded version chain:** versions are now bounded at three, as `chain.spthy`'s DEPTH3.
  - **Freshness** (`no_earlier_proof_approved_again`, review 042 D) still didn't terminate, in two formulations: over approvals, then over the held versions with induction. It is stated in a comment, not run, and the README and the audit brief say so. Its mutation `MUT_NO_VERSION_CHECK` went with it.
  - **Added:** `MUT_OWN_NO_PROOF` (the own approval without the proof, as before review 063 A), for the main lemma.
  - **Result:** six lemmas as expected in 39 s; `MUT_OWN_NO_PROOF` breaks `own_approval_needs_the_vault_and_the_phrase` in 1 s, `MUT_OWN_ANY_BUNDLE` breaks `own_approval_only_the_newest_bundle` in 29 s.
- **Full `npm run check:formal`** (2026-11-28): six models, every lemma as expected, every mutation caught, about 7.5 minutes. `MUT_REUSE` took 91 s against 794 s in review 081's run.
- **Step 3:** the README's sections for both models, with their abstractions and results; the run time; `recovery.spthy`'s pointer to `own-rekey.spthy`; the audit brief's area 10; the ledger.
- **No lemma was falsified unexpectedly:** no protocol finding.
- **Change review:** 082, next.
