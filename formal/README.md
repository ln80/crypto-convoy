# Formal models

Symbolic models of crypto-convoy's sub-protocols, checked with [Tamarin](https://tamarin-prover.com). The attacker controls the network and the server; primitives are ideal; each security property is a lemma that Tamarin proves for every interleaving of unboundedly many sessions, or refutes with an attack trace. Plan: `.agents/plans/027-formal-model.plan.md`.

The models check the design, not the TypeScript: the tests and the vectors check the code. Out of scope: libsodium and parameters, side channels, PIN guessing and the OPRF math, availability, the content layer, parsers.

## Running

Tamarin 1.12.0 with Maude 3.5.1. Where Tamarin has a native build (Linux, Apple Silicon: `brew install tamarin-prover/tap/tamarin-prover` after `brew trust tamarin-prover/tap`), `check:formal` uses it. Intel macOS has none, and Homebrew there builds it from source with LLVM, Rust and GHC; use the container instead, built from the release binaries, each pinned by its SHA-256:

```sh
docker build --platform linux/amd64 -t crypto-convoy-tamarin:1.12.0 formal
npm run check:formal
```

`check:formal` runs each model in batch, compares every lemma's result with `expected.json`, and runs each mutation, which must break the lemma it names. A model may run several times with preprocessor flags (`chain.spthy` with `DEPTH3`). About 8 minutes in the container (2026-11-28, an Intel Mac, six models): the chain about 3 minutes (most of it the attack searches), the invite and own-rekey models under a minute each, the mutations seconds each, except `MUT_REUSE`, whose search varied from 91 s to 13 minutes between two runs. Existence lemmas are searched breadth-first (`--stop-on-trace=BFS`): depth-first, the search can follow the chain forever. With neither Tamarin nor the image it skips with a note. To step through a proof or an attack trace: `tamarin-prover interactive formal/` (or `docker run --rm -p 3001:3001 -v "$PWD/formal:/formal" --entrypoint tamarin-prover crypto-convoy-tamarin:1.12.0 interactive --interface='*4' .`), then open http://127.0.0.1:3001.

## How a model is trusted

- **Executable:** an honest run completes (`executable`), so no lemma holds vacuously.
- **Known attacks:** the attacks the threat model accepts are found as traces (`attack_TH…`). If one weren't, the attacker or the model would be too weak.
- **Mutations:** removing one check (`-D=MUT_…`) breaks the lemma that relies on it.
- **Traceability:** each rule cites its protocol step, each lemma its SP- or TH- id.

## Models

### `transfer.spthy`: moving a team's keys between contexts (§3.8)

Roles: the vault of account A, which holds the team's bundle (member keys and anchor floor); a receiving context C, which asks for account A and team T; the integration's channel between them.

| Lemma | Property | Expected |
| --- | --- | --- |
| `executable` | an honest transfer completes | trace found |
| `keys_secret_on_authentic_channel` | SP-02: on a channel only the integration writes, the attacker learns no member key, though it reads every request and transfer | verified |
| `accepts_only_exports_on_authentic_channel` | SP-02: there, a receiver accepts only keys the vault exported to it | verified |
| `transfer_opens_only_for_its_account_and_team` | SP-02: even on a channel the attacker writes, a receiver accepts another team's or account's real keys only if they leaked: the account key, a receiver's secret, or an export to a key no receiver made (TH-39) | verified |
| `receiver_opens_once` | §3.8 step 3: a receiver opens one transfer, replays included | verified |
| `floor_arrives_intact` | D-66: even on a channel the attacker writes, real keys arrive with the floor the vault holds, unless they leaked as above | verified |
| `attack_TH39_substituted_request` | TH-39, accepted: on a channel the attacker writes, a substituted request receives the keys | trace found |
| `attack_TH49_forged_transfer` | TH-49, accepted: there, a receiver accepts keys no vault exported | trace found |

Mutations: `MUT_NO_CONTEXT` (the box carries no account or team) breaks `transfer_opens_only_for_its_account_and_team`; `MUT_REUSE` (the receiver keeps its key) breaks `receiver_opens_once`.

Abstractions:

- `seal` is ideal public-key encryption with an anonymous sender (`aenc`), as libsodium's sealed box (§3.2), with the context inside the box.
- A bundle's private keys are one fresh secret; its floor is public, as an anchor is.
- The request carries the team; in §3.8 it is the receiver's public key alone, and which team to export is the integration's (D-29). The same on an authentic channel; on one the attacker writes, it chooses the team either way.
- The check against the published `member-keys` record (§3.8 step 3) is left out: it binds keys to what the server serves, which the server controls (TH-49).
- The channel is the integration's duty (D-29): the attacker always reads it and replays it; `Chan_inject` stands for a channel the server or a script can write. Lemmas about the duty exclude injection; the accepted attacks need it.
- The floor sent is the tip the vault verified when it exports (review 055 A); the model's floor is that value, whichever it is.
- One reveal per actor: the account key (A7, A9 in the vault: every bundle) and a receiver's secret (A9 in the receiving context), read from a record of its own so a reveal doesn't renew the receiver.
- "Leaked" is stated as protocol events (a reveal, or an export to a key no receiver made), not as the attacker's knowledge `K(k)`: in Tamarin, `K` marks only a term the attacker sends, so a lemma excusing `K(k)` misses an attacker who learns `k` and builds a box with it.

Results (Tamarin 1.12.0, 2026-10-30; re-run 2026-11-28, review 081): every lemma as expected.

| Lemma | Result |
| --- | --- |
| `executable` | trace found, 6 steps |
| `keys_secret_on_authentic_channel` | verified, 7 steps |
| `accepts_only_exports_on_authentic_channel` | verified, 7 steps |
| `transfer_opens_only_for_its_account_and_team` | verified, 30 steps |
| `receiver_opens_once` | verified, 14 steps |
| `floor_arrives_intact` | verified, 15 steps |
| `attack_TH39_substituted_request` | trace found, 4 steps |
| `attack_TH49_forged_transfer` | trace found, 6 steps |
| `MUT_NO_CONTEXT` | breaks `transfer_opens_only_for_its_account_and_team` only (7 steps) |
| `MUT_REUSE` | breaks `receiver_opens_once` only (12 steps) |

What it shows:

- The integration's channel needs to be **authentic, not secret**: the attacker reads every request and transfer in `keys_secret_on_authentic_channel` and still learns no key. D-29's "a channel the server can't write" is exactly the assumption needed.
- On a channel the attacker writes, the two accepted attacks are the only gains: the account and team inside the box, single use and the floor still hold for every transfer the vault sealed to a real receiver. Everything else follows from TH-39's leak.
- No attack outside TH-39 and TH-49 was found.

### `chain.spthy`: the team key chain, roster seals and the owner rule (§4.5, §6.1, §6.4, §6.6)

Roles: owners, who create a team and rotate it, each version rostering its owner and one member, sealing a fresh team key to both and wrapping the previous key under it; members, who join at version 1, with or without the invite anchor, and follow the chain; the server, which serves any stored record in any order, withholds, and stores forged records signed with stolen keys.

| Lemma | Property | Expected |
| --- | --- | --- |
| `executable` | a member joins with the anchor and accepts the next version | trace found |
| `owner_rule` | SP-05: a member accepts a version only if the owner of the version it holds signed it, unless that owner's key was stolen; a removed owner's signature is refused | verified |
| `anchored_join_holds_the_real_version` | SP-07: with the invite anchor, a joiner holds the real version 1, its key and its owner | verified |
| `one_honest_successor` | helper: an honest version has at most one honest successor | verified |
| `no_fork_without_owner_key` | SP-05: members holding a version from one owner never accept two different next versions, nor one with two keys, unless that owner's key was stolen | verified |
| `link_wraps_the_held_key` | §4.5: with no signing key stolen, the previous-key link a member accepts wraps the key it holds | verified |
| `attack_TH04_first_contact` | TH-04, accepted: without the anchor, a joiner holds a version 1 nobody created for that team | trace found |
| `attack_TH38_split_view` | TH-38, accepted: with a stolen owner key, a member accepts a next version other than the one its owner wrote | trace found |
| `attack_037A_wrong_previous_key` | review 037 A, accepted: with a stolen owner key, a member accepts a version whose link wraps another key | trace found |

With `DEPTH3` (three versions):

| Lemma | Property | Expected |
| --- | --- | --- |
| `executable_depth3` | an honest run completes | trace found |
| `team_key_reaches_only_rostered_accounts` | SP-04, SP-06: a version's key is learned only from an account rostered at that version or a later one of the same chain: a removed member learns no later key, and a stolen owner signing key alone learns none | verified |

Mutations: `MUT_NO_OWNER_RULE` (a member accepts a next version signed by anyone) breaks `owner_rule`; `MUT_SEAL_TO_REMOVED` (a rotation also seals to the member it removes) breaks `team_key_reaches_only_rostered_accounts`.

Abstractions:

- Signatures are ideal: the server's store is a fact only two rules write, an owner's rotation and a forgery under a key the attacker stole (restriction `ForgeOnlyWithStolenKey`). A member reads any stored record, in any order. A second forging rule builds the seals from a key the attacker supplies; it adds no power, only spares the search.
- A version's identity is `<parent, name>`, standing for the version number; "a later version" is the subterm relation. The invite anchor names the whole record, as a record hash does.
- A roster seal binds the team alone, looser than §4.5 (version number and keys hash), and the previous-key link binds nothing (§4.5: team and version), so the attacker may move either between records, more than the protocol allows. Review 042 A checked that every result holds with this looser seal.
- One owner per version and two roster entries; an owner may hand over to an account it rosters. Several owners, which TH-38 needs without a stolen key, are not modelled.
- Readers are the member of a record's second roster slot: an owner never follows the chain as a reader. The reader checks don't depend on the role, but the lemmas are proven for that slot.
- Each account has one signing key, never replaced: reader check 3's "same key" and the owner key replacement of §6.7 and §6.8 step 3 (an old owner key refused after a re-key) are not modelled.
- Accounts publish one encryption and one signing key each, in an authentic registry: approving keys is a human's (AS-06).
- One anchor per member, the version it holds; floors and the vault's anchor are not modelled (local state over the same chain check), so review 041 A's planted floor is out of this model.
- Secrecy is proven for chains of three versions (`DEPTH3`): with unbounded rotations, the proof follows the previous-key links without end. Teams, accounts and sessions stay unbounded. The structural lemmas hold on the unbounded chain.

Not covered: the write floor and catch-ups of plans 033 to 043. Not covered either: rollback and roots. The model checks the join from an invite anchor, not SP-07's refusal of a chain without the anchor, nor the floor and the vault's anchor as roots (D-50, D-54, D-66), nor 041-A's planted floor. They are local checks over the same chain; the external audit's brief names them.

Results (Tamarin 1.12.0, 2026-10-31; re-run 2026-11-28, review 081): every lemma as expected, each mutation breaks only its lemma.

What it shows:

- A removed member learns no later team key, with no help from the server: the roster seals and the forward-only previous-key links are enough (SP-06), at least over three versions.
- A stolen owner signing key alone reveals no team key: it can sign versions, not open them. Its gains are the ones the threat model accepts: split views (TH-38) and a wrong previous-key link (037-A).
- Without the invite anchor, first contact is trust on first use (TH-04); with it, the joiner holds the real version.
- No attack outside TH-04, TH-38 and 037-A was found.

### `recovery.spthy`: the recovery proof (§4.2, §5.11, §6.8)

Roles: the user, whose phrase gives a recovery signing key; the vault, whose recovery wrap stores the recovery public key that keys made without the phrase carry; the owner's `reconcile`, which approves new member keys alone only if their recovery signature verifies against the recovery key the account's held keys carry.

| Lemma | Property | Expected |
| --- | --- | --- |
| `phrase_key_secret` | helper: the phrase's key is learned only from a leaked phrase | verified |
| `held_keys_carry_the_phrase_key` | helper, by induction over approvals: held keys carry the phrase's key, unless the phrase leaked or an account-key holder rewrote the stored key | verified |
| `executable` | the user's re-key with the phrase is approved alone | trace found |
| `proof_needs_the_phrase` | SP-22, SP-23: keys approved alone were made by the user with the phrase, unless the phrase leaked or the stored key was rewritten; a session thief, publishing any keys, gets none approved | verified |
| `proven_keys_carry_the_phrase_key` | D-56: keys proven with the phrase carry the typed phrase's own key, whatever the vault stores | verified |
| `attack_TH41_leaked_phrase` | TH-41, accepted: a leaked phrase proves a re-key the user never made | trace found |
| `attack_TH12_rewritten_stored_key` | TH-12, SP-23 Limit, accepted: keys made without the phrase after an account-key holder rewrote the stored key carry the attacker's key, so its re-keys are proven there | trace found |

Mutations: `MUT_CHECK_CARRIED` (`reconcile` checks the proof against the key the new keys carry) breaks `held_keys_carry_the_phrase_key`; `MUT_STORED_KEY` (a re-key with the phrase carries the stored key) breaks `proven_keys_carry_the_phrase_key`. A helper marked `[reuse]` is assumed by the lemmas after it even when it fails, so a mutation names the lemma that actually fails, and the baseline requires every helper verified.

Abstractions:

- Member keys are `<'mk', team, account, signing public key, recovery public key>`. The self-signature is left out: it proves nothing about who made the keys.
- Signatures are ideal: recovery signatures live in a store that only the user, with the phrase, and the attacker, with a key it knows, write. Team and account names are public.
- Held keys are pinned by the roster (keys hash), so the attacker can't choose them; a human approves only keys the user made (AS-06).
- The vault's stored recovery key is a store of every key written: the real one, and any an account-key holder writes; the vault may read any of them, as a server replaying an earlier recovery wrap makes it (§4.1).
- Owners' own re-keys (D-47), approved by holding the keys, are in `own-rekey.spthy`; a phrase replaced with the PIN alone is not modelled.

Not covered: freshness. The version number orders re-keys, and `reconcile` approves only keys newer than those held (§6.9, `proofOf`). The model leaves the version out and approves any proven record, an earlier one included, which is safe for its lemmas, but none of them states that an earlier proven record, whose private keys a device thief may have copied, is never approved again.

Results (Tamarin 1.12.0, 2026-10-31; re-run 2026-11-28, review 081): every lemma as expected, each mutation breaks its lemma; about 6 seconds.

What it shows:

- A session thief who publishes any keys under the account gets none approved: the proof is checked against the key the *held* keys carry, never the one the new keys carry (`MUT_CHECK_CARRIED` is exactly the attack it stops).
- The only routes to an automatic approval the user didn't make are the two the threat model accepts: a leaked phrase (TH-41) and keys made without the phrase after the stored key was rewritten (TH-12). Re-keying with the phrase ends the second, since proven keys carry the typed phrase's key (D-56).

### `invite.spthy`: the invite proof, the owner's side (§3.5, §4.2, §6.4, §6.9, D-68; plan 044)

Roles: an owner, who draws an invite seed and signs a ticket over the invite public key, bound to the team and, for a bound invite (review 052 B), to the invitee's account; the owner's delivery of the link, outside the server; a joiner, who publishes its member keys signed by the invite key; the owner's client, which reads served keys as invite-proven.

| Lemma | Property | Expected |
| --- | --- | --- |
| `executable` | an owner-delivered invite yields keys read as proven | trace found |
| `proven_keys_come_from_the_link` | SP-24, review 047 B: keys read as invite-proven for an account were made by that account with the invite, unless the owner key was stolen or the link reached the attacker; the server alone substitutes no joiner's keys | verified |
| `binding_read_is_the_signed_one` | review 052 B, review 082 A: the binding a proof is read with is the one the owner signed, so a leaked bound link reads neither as unbound nor as bound to another account | verified |
| `bound_invite_proves_only_its_account` | review 052 B: a bound invite's proof counts only for its invitee. It restates the client's comparison (`BoundTicket`); with the lemma above, a bound invite proves only its invitee's keys, even once the link leaked | verified |
| `attack_TH43_link_holder` | TH-43, accepted: someone holding an unbound link proves keys of its own | trace found |
| `attack_TH04_server_delivered` | TH-04, accepted: a link the server delivered lets it prove keys of its own for the joiner's account | trace found |

Mutations: `MUT_NO_TICKET_CHECK` (the proof reads without the ticket) breaks `proven_keys_come_from_the_link`; `MUT_UNBOUND_READ` (a bound ticket counts for any account) breaks `bound_invite_proves_only_its_account`; `MUT_BINDING_UNSIGNED` (the ticket verifies, but the binding is read from the record) breaks `binding_read_is_the_signed_one`. The bound-invite lemma holds even with the ticket check removed (review 082 A): the signed-binding lemma is what tests the ticket.

Abstractions:

- Ideal signatures. One owner per team, never replaced: an invite stops proving once its owner re-keys or leaves (D-68), which needs owner changes, not modelled.
- The joiner's check of the chain from the link's anchor is `chain.spthy`'s (`anchored_join_holds_the_real_version`), not repeated.
- The server is the attacker: it publishes any member keys under any account. It reads a link only through `Deliver_by_server` (TH-04) or `Link_kept` (TH-43); `Deliver_by_owner_*` is the integration's authentic, secret delivery.
- The bound check is a restriction on what the owner's client reads (`BoundTicket`), as the code's comparison of the ticket's invitee with the account. The code verifies the ticket with the account among the signed fields (`ticketSigner`), so the binding is never read from an unsigned field, as `binding_read_is_the_signed_one` assumes.

Results (Tamarin 1.12.0, 2026-11-28): every lemma as expected in 37 s; each mutation breaks its lemma in about 4 s.

What it shows: D-68's owner side holds as designed. Keys an owner reads as invite-proven come from the link, so the server alone can't substitute a joiner's keys (047 B), and a bound invite can't prove another account's keys even when its link leaked. The only gains left are the accepted ones: a leaked unbound link (TH-43), and a link the server delivered (TH-04).

### `own-rekey.spthy`: owners' own re-keys (§6.8, §6.9, D-47; plan 044)

`recovery.spthy`'s abstraction of the recovery proof, with key versions, the vault's newest bundle, and the owner's own `reconcile`. It is a separate model: versions need the held keys as a linear fact, which `recovery.spthy`'s lemmas and search don't.

| Lemma | Property | Expected |
| --- | --- | --- |
| `phrase_key_secret`, `held_keys_carry_the_phrase_key` | helpers, as in `recovery.spthy`, over versioned keys | verified |
| `executable` | an owner's own re-key with the phrase is approved by its own `reconcile` | trace found |
| `own_approval_needs_the_vault_and_the_phrase` | D-47, SP-23: keys an owner's own `reconcile` approves were made by its vault with the phrase, unless the phrase leaked or the stored recovery key was rewritten. Derived from the proof: it would hold without the vault's bundle (review 082 B) | verified |
| `own_approval_only_the_newest_bundle` | review 061 A: an owner's own approval never counts a bundle its vault had already replaced. It restates the restriction `NewestBundle` (review 082 B) | verified |
| `attack_065A_pending_copy` | TH-13, review 065 A, accepted: a proven re-key copied while it was the vault's newest is approved by another owner's `reconcile` after the vault replaced it, the newer keys hidden | trace found |

Mutations: `MUT_OWN_NO_PROOF` (the owner's own approval skips the proof, as before review 063 A) breaks `own_approval_needs_the_vault_and_the_phrase`; `MUT_OWN_ANY_BUNDLE` (any bundle the vault ever held counts, as before review 061 A) breaks `own_approval_only_the_newest_bundle`.

Abstractions:

- **Versions:** bounded at three (1, 2, 3), as `chain.spthy`'s DEPTH3. Unbounded, the search follows the vault's history without end: every lemma timed out, the trivial `phrase_key_secret` included. "Newer" is a table of those versions.
- **The vault's bundles:** every bundle the vault made is a persistent record. "The newest" is a restriction on the vault's own history (`NewestBundle`), as the code compares the session's newest bundle: the model assumes that check, it doesn't derive it; the code's is tested in `test/security/secure-account.test.ts` (the 061 A and 063 A cases). A rule that consumed and re-produced the vault's newest unchanged made the search loop.
- **A device thief's copy:** every proven re-key is published when made (`!Proof`, `Out`), which over-approximates a thief keeping a pending one (TH-13). `Copy_bundle` only marks the copy in the 065 A trace; the attacker gains nothing from it (review 082 C).
- **The server:** it serves any subset of the published keys, so it can hide the newest (TH-13).

**Not proven: freshness** (review 042 D). That once keys of a version are approved, keys of an earlier version are never approved again: every approval requires keys newer than the keys held (restriction `Newer`), but proving that the keys held at an approval are the latest approved needs an induction over the linear chain of held keys. That induction didn't terminate within minutes in two formulations, with versions bounded at three, nor did a split into the bound's two cases without induction (review 082). The lemma is stated in the model's comments, not run; the audit brief lists it.

Results (Tamarin 1.12.0, 2026-11-28): every lemma as expected in 39 s; the mutations break their lemmas in 1 s and 29 s.

What it shows: D-47 holds as designed. An owner's own approval needs the phrase's proof, derived, and the mutation without it is review 063 A. The newest-bundle check (review 061 A) is assumed as a restriction and tested in the code; its mutation shows only that the restriction is what the lemma rests on. The accepted 065 A gain, a pending copy approved by another owner when the server hides the newer keys, appears as a trace.

## Not modelled

Account rotation (§5.7): the credential snapshot, the late listing and the adoption of plan 041 are tested (`test/security/account-rotation.test.ts`), not modelled (review 081 C).

### `post-quantum.spthy`: a team that switches suite, with a quantum computer (§15)

Roles: owners and members, whose accounts publish X-Wing keys (`member-kem`); the server, which records everything and serves any `member-kem` it can build; a sender, who has an inbox link. **Every X25519 secret key is public from the start**, and any Ed25519 key can be broken at any time.

| Lemma | Property | Expected |
| --- | --- | --- |
| `kem_secret_needs_the_seed` | helper, §15.2: an X-Wing secret is known only with the bundle's seed, never from the broken signing key | verified |
| `sealed_keys_are_published` | helper, §15.2: a version is sealed to a key its account published, unless someone could sign for it before | verified |
| `executable` | a `cc1` team switches and a member opens the new version | trace found |
| `recorded_team_key_stays_secret` | SP-28: a post-quantum version's key is learned only from the seed of an account rostered then or later, or by who could sign for one **before** the version was sealed | verified |
| `recorded_submission_stays_secret` | SP-28, SP-14: the same for submissions to an inbox of the suite, whatever key the server served | verified |
| `attack_TH32_recorded_cc1` | TH-32, accepted in `cc1`: a recorded `cc1` version opens | trace found |
| `attack_live_forged_member_kem` | SP-28 Limit, accepted: Ed25519 broken live puts the attacker's key in the roster | trace found |

Mutations: `MUT_GO_BACK` (a switched team may write a `cc1` version: its link then gives the earlier key), `MUT_MIXED` (one `cc1` seal in the roster) and `MUT_NO_KEM_CHECK` (the owner doesn't check a `member-kem`'s signature) break `recorded_team_key_stays_secret`; `MUT_KEM_FROM_SIGNING_KEY` (the X-Wing secret derived from the signing key) breaks `kem_secret_needs_the_seed`, the helper later proofs assume; `MUT_NO_LINK_CHECK` (the sender doesn't compare the served key with the link's hash) breaks `recorded_submission_stays_secret`.

Abstractions:

- An X-Wing seal is ideal public-key encryption to a key of its own. The model gives away the X25519 half everywhere, so it says what holds when only ML-KEM-768 does; the combiner itself is X-Wing's own proof.
- Breaking Ed25519 gives the signing key hashed from the seed, not the seed.
- Versions are the honest owner's: owner signatures, forged chains and the reader's never-back check are not in this model (`chain.spthy` has the first two; `cc1-xwing.draft1.json` and the security tests have the last).
- **Two versions of a team at most**, in every order of suites, two roster entries each. Teams, accounts and sessions are unbounded. Three versions didn't finish.
- `keysHash`, version numbers and the inbox record's bindings are left out: the attacker may move seals between versions, more than the protocol allows.
- The PIN wrap (§15.5) is not modelled: a leaked bundle is `Reveal_seed`, whatever leaked it.

Results (Tamarin 1.12.0, 2026-12-25): every lemma as expected, each mutation caught; about 10 minutes, half of it the search for `attack_live_forged_member_kem`.
