# Review 081: change, the formal models against the protocol since plan 027

Mode: `change`, in this session. Scope: `formal/` (last changed `20d50fe`, review 042), against the protocol at `9b6d234`: D-67, D-68 (plans 028, 029), D-69 (plan 030), and plans 031 to 043. Read only; `npm run check:formal` run in the Tamarin container.

## Checked

- **`npm run check:formal`** (Tamarin 1.12.0, container `crypto-convoy-tamarin:1.12.0`, 2026-11-28): every lemma as expected, every mutation caught, in four runs.

  | Run | Time |
  | --- | --- |
  | `transfer.spthy` | 6 s |
  | `MUT_NO_CONTEXT` | 2 s |
  | `MUT_REUSE` | 794 s |
  | `chain.spthy` | 178 s |
  | `MUT_NO_OWNER_RULE` | 23 s |
  | `DEPTH3` | 11 s |
  | `MUT_SEAL_TO_REMOVED` | 20 s |
  | `recovery.spthy` | 4 s |
  | its two mutations | 3 s and 2 s |

- **Each change since plan 027,** against what each model states and leaves out:

| Change | Model | Status |
| --- | --- | --- |
| D-67 `inboxLinkKey`; D-69 the inbox record's key and submissions | — | Content layer: out of every model's scope (README) |
| D-68 owner-delivered invites, the ticket, the join proof; bound invites (052 B) | `chain.spthy` | **Not modelled** (A) |
| 055 A: the transfer carries the verified tip as its floor | `transfer.spthy` | Covered: the model's floor is "the floor the vault holds", and the tip is what it holds when it exports. README text (D) |
| 057 A, 061 B: keys below a version an account held are refused | `chain.spthy` | Approvals are a human's in the model (AS-06): not modelled, owner side |
| 057 B, 059 B, 061 D, 073 D and E, plans 042 and 043: anchors only advance, catch-ups, the write floor, the session's floor | — | Local state over the same chain check: out of scope by design ("Not covered: rollback and roots"); in the audit brief (area 4) |
| 059 A: a rotation's reload finds the record it built | `chain.spthy` | Local check after a write: out of scope |
| 061 A, 063 A, 065 A, 067 A: an owner's own re-keys (D-47) | `recovery.spthy` | **Not modelled** (B); the README says so |
| 059 C, 073 B and C: `secureAccount`'s re-keys, the rotation's credential snapshot, the adoption | — | Account rotation (§5.7) has no model (C) |
| Plans 040 to 042: key lifetimes, drafts, wipes | — | Implementation: out of scope ("the models check the design, not the TypeScript") |

## Findings

### A. D-68's invite proof isn't modelled

- **Kind:** missing coverage. **Severity:** medium: the mechanism closed a one-actor finding (047 B, the server substituting a joiner's keys), and the audit will lean on the models.
- **Disposition:** extend `chain.spthy` (a plan).
- **What D-68 adds:**
  - the owner's ticket signs an invite public key (and, bound, the invitee's account);
  - the joiner verifies the chain from the link's anchor, and signs its member keys with the invite key;
  - the owner approves those keys without a human, because the ticket's key signed them (§6.4, §6.5, SP-24).
- **The model today:** it has the joiner's side only (`anchored_join_holds_the_real_version`); approvals are a human's (AS-06).
- **Proposed lemmas:**
  - **invite-proven keys:** keys an owner approves as invite-proven were published by an account holding that invite's seed, unless the link leaked (TH-43) or an owner key was stolen (TH-17); with a bound invite, only by the invitee;
  - **the server alone substitutes no joiner's keys** (047 B);
  - **accepted attacks as traces:** TH-43 (a link holder proves its own keys), and the server delivering the link (TH-04);
  - **a mutation without the ticket check.**

### B. Owners' own re-keys (D-47) aren't modelled

- **Kind:** missing coverage. **Severity:** medium: four adversarial rounds in a row found something here (061 A, 063 A, 065 A, 067 A).
- **Disposition:** extend `recovery.spthy` (a plan).
- **What D-47 says:** an owner's own `reconcile` approves the owner's re-key alone, only for keys the vault holds as its newest bundle and proven with the phrase.
- **What the model leaves out:** the README says so. The freshness gap of review 042 D (an earlier proven record approved again) is still open there too.
- **Proposed lemmas:**
  - an owner's own approval approves only keys this vault made with the phrase, unless the phrase leaked or the stored key was rewritten;
  - a proven re-key copied while pending is approved only with the server hiding the newer one (065 A, accepted) as a trace;
  - freshness: an earlier proven record is never approved again.

### C. Account rotation (§5.7) and its races have no model

- **Kind:** missing coverage. **Severity:** low for the models: it is a local and store-ordering protocol, which Tamarin can model but which the audit brief's race harness (area 6) and review 073's tests address more directly.
- **Disposition:** accept for the models; the audit brief names it.
- **Where:** plan 041's credential snapshot, late listing and adoption, and review 076 C's double failure, are tested in `account-rotation.test.ts`, not modelled.

### D. The README's results and notes predate this run

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text.
- **Where:** `formal/README.md`.
  - The results are dated 2026-10-30 and 31, and "about 5 minutes in the container" is now over 17 minutes: `MUT_REUSE` alone took 794 s.
  - The transfer's abstractions don't say that the floor sent is the tip the vault verified (055 A).
  - "Not covered" doesn't name D-68's owner side, the account rotation, or the write floor.
- **Fix:** date this run, its times, those three lines.

## Stop rule

No finding in the protocol: the models pass, and A and B are coverage. The protocol stays a freeze candidate (reviews 075 and 076).

**Recommended next:** a plan for A and B (model work only), with its own mutations, before the audit. They are the areas the audit brief ranks among the most consequential (areas 5 and 10), and the ones the reviews kept finding things in.
