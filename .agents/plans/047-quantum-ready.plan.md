# Plan 047: post-quantum key exchange (suite `cc1-xwing`)

Status: approved by the user (2026-12-25), as a draft on `feat/quantum-ready`, not merged for now. Spec written (step 1). Reviews: [088](../reviews/088-design-quantum-ready-cc2.md) (`design`, fresh-context reviewer), [094](../reviews/094-change-post-quantum-draft.md) (`change`). Since the plan was written, the suite was renamed from `cc2`, and its spec put in one section, protocol §15.

**Base:** rebased on 1.3.0 (per-share keys, D-71, SP-27, §4.12, prefix `"2"`). This plan holds D-72, SP-28, protocol §15 and prefix `"3"`.

**Where this plan and §15 differ, §15 wins.**

## Context

Records stored today can be opened by a future quantum computer (TH-32, "harvest now, decrypt later"). Only two stored things depend on X25519:

- **Roster seals** (§4.5): the team key, and through the chain every earlier one.
- **Inbox submissions** (§4.10): the submission's content key.

Everything else stored is symmetric (XChaCha20-Poly1305, BLAKE2b, Argon2id) and stays as it is. Signatures (Ed25519) can only be forged live, once such a computer exists, so nothing recorded today is lost by changing them later.

User's constraints (2026-12-23): most of the quantum readiness for the least complexity and cost; `cc1` stays fully supported; teams are mostly under 100 members; no roster redesign now.

## Goals

1. In a team that has switched, content written from then on resists an attacker who records everything the server stores and later breaks X25519: new team keys, new items, and submissions to `cc1-xwing` inboxes. For accounts with a PIN, this needs the server duty of section 6.
2. `cc1` stays fully supported: with the setting off, the library writes exactly what it writes today; a `cc1` team keeps rotating, inviting and writing.
3. No recovery phrase, no approval and no new screen for members.

Not goals: signatures (ML-DSA), protecting what was already recorded, a smaller roster.

## Design

### 1. The `cc1-xwing` suite: `cc1` with another `seal`

**Name.** The id says what the suite is: `cc1`, with X-Wing for its seals. `cc2` stays free for a change that isn't about quantum computers (a new AEAD, for example), and both together would be `cc2-xwing`. Not `cc1-pq`: signatures stay Ed25519, so the name would promise too much. An id is opaque: it names one fixed set of algorithms, and no code splits it or combines its parts.

Most records stay `cc1` in a switched team, so "writers use the newest" no longer holds, whatever the name. §10 and rule 1 of `AGENTS.md` become: readers accept a fixed list, and the protocol says which suite a writer uses for each record type.

X-Wing (X25519 + ML-KEM-768) from libsodium replaces `crypto_box_seal`:

`seal(publicKey, name, context…, body)` = `ct ‖ nonce ‖ ciphertext`, where `(ct, ss)` = X-Wing encapsulate(`publicKey`) and `(nonce, ciphertext)` = `wrap(ss, name, context…, body)` (§3.1).

- It reuses `wrap`, so the context is associated data and there is no new construction. Overhead: 1120 + 24 + 16 bytes.
- Any failure to decapsulate or unwrap is `DECRYPTION_FAILED`; a public key libsodium refuses is `MALFORMED_RECORD`.
- The containing record's suite chooses the seal. This replaces §10's "seals use the recipient key's suite": recipients' `member-keys` stay `cc1`.
- Every other primitive is `cc1`'s.

**Binding.** In `cc1-xwing`, `label(name)` = `"crypto-convoy/cc1-xwing/"` followed by `name`. Every signature, hash and associated data of a `cc1-xwing` record then names its suite, so a relabelled record fails (review 059 G). `cc1` keeps its `"crypto-convoy/v1/"` labels. Each hash uses the suite of the record it hashes: `keysHash` the `member-keys` record's (`cc1`), `prevHash` the previous version's.

**Where it is read.** Only four record types may declare `cc1-xwing`: `member-kem`, `team-key-version`, `inbox`, `submission`. Any other is `UNSUPPORTED_VERSION`. Items, shares, wraps, member keys, invites and transfers stay `cc1`.

**Shares (D-71) need nothing.** Their secret and wrap are symmetric, derived from the team key: a share of an item written after the switch is protected with it, and one of an older item stays exposed with that item. Link pages open both without an update, since `share` and `item` records don't change.

### 2. A member's X-Wing key, with no re-key

The key is **derived** from the bundle the member already holds:

`kemSeed` = keyed BLAKE2b-256(key = `signingSeed`, message = `enc(string label("member-kem-seed"), teamId, accountId, u32 memberKeysVersion)`), the 32-byte X-Wing secret key.

A quantum attacker gets the Ed25519 scalar from the public key, not the seed (it would have to invert SHA-512). The member keys bundle, its wrap and transfers don't change.

New public record **`member-kem`** (`cc1-xwing`): `{ teamId, accountId, memberKeysVersion, kemPublicKey (1216), signature }`, `signature = sign(memberSigningKey, "member-kem", teamId, accountId, u32 memberKeysVersion, bytes kemPublicKey)`.

- It is not a re-key: same keys version, same identity, valid only with the signing key the roster or the approval already pins by `keysHash`. Whoever can sign it holds the bundle, which already opens the team. A re-key replaces it. D-38 and SP-23 are untouched.
- **When.** With `postQuantum` on, or in a team already in `cc1-xwing`: in the same batch as any new `member-keys`; and for keys already published, once, when the vault opens or exports the team (§5.8 step 3), until the team has switched.
- **Server rule.** Write-once, by its account, and only for a `member-keys` record that exists or is created in the same batch. Without it, someone with the account's session could write junk at the next version and make every re-key fail for good.
- **Valid** means: the signature verifies with that keys version's signing key, and libsodium accepts the X-Wing key (checked by an encapsulation). An invalid record counts as missing.
- If the published key isn't the one the vault derives, the vault reports the team as `foreign-member-keys`, and a re-key replaces it.
- Members never read it. Only an owner building a rotation does.

### 3. Switching a team

- A rotation writes a `cc1-xwing` version when the setting is on and **every** recipient has a valid `member-kem`. Otherwise, in a `cc1` team, it writes `cc1` as today.
- **Never back:** a `cc1` version after a `cc1-xwing` one is `TRUST_FAILURE` (`chain_conflict`). A later suite defines what it may follow when it is added; until then, readers refuse it as unknown.
- **In a `cc1-xwing` team, keys without a valid `member-kem` are never approved:** `reconcile` drops that approval and reports it, the account keeps the keys it holds, and removals go ahead (as D-64). Only a *held* key with no valid record stops a rotation; it had one when it was sealed to, so only the server can cause that.
- **New teams** start in `cc1-xwing` when the setting is on: version 1 and the creator's `member-kem` go in the creation batch.
- `reconcile` runs a rotation when the only thing to do is the switch: same holders, same keys, so it never widens access (SP-22).
- The overview reports `suite` and the accounts still missing a key.
- A `cc1-xwing` record holds about 220 members with 36-byte ids (§2's 384 KiB). A larger team stays `cc1`, and the overview says so. The documented limit for `cc1-xwing` teams is 200; past the record's size, an approval is refused as today.

The version record's layout is unchanged. Its signed payload covers `BLAKE2b-256(sealedTeamKey)` instead of the bytes, as it already does for `wrappedPreviousKey`: a store can later leave the seals out of old versions without changing the chain (100 members × 100 versions: 17 MB becomes 1.3 MB). It costs one hash per entry now, and can't be added to `cc1-xwing` records afterwards.

### 4. Inboxes

In a `cc1-xwing` team, a new inbox is `cc1-xwing`: an X-Wing key pair, the 32-byte secret wrapped as today. A 1216-byte key doesn't fit a link, so the link carries its hash: `"3"` followed by BLAKE2b-256(`enc(string label("inbox-public-key"), bytes publicKey)`) in base64url.

`beginSubmission(linkKey, teamId, inboxId, publicKey)`: the page gets the public key from the server and the library refuses one that doesn't match the hash (`TRUST_FAILURE`, `key_mismatch`). A `"3"` value decodes to its own type, never to a key, and is refused as an item key or a share secret.

`takeLinkKey({ kind: "inbox" })`, on the inbox page, accepts `"1"` (a public key) and `"3"` (its hash); without `kind`, only `"1"`, as today. Accepting both on one page doesn't break plan 048's rule that the route decides: both lead to the same operation, and whoever can rewrite the link can already put their own key in it (TH-21). `inboxLinkKey` hashes the public key recomputed from the unwrapped secret.

Existing `"1"` links and inboxes keep working in `cc1`, and **stay exposed** until the integration replaces them (`replaceInbox`).

### 5. Turning it on

One setting, `postQuantum` (default off), governs publishing `member-kem` in `cc1` teams, switching, and the suite of new teams. Reading `cc1-xwing` is always on. An integration deploys the release, waits until its clients run it, then turns the setting on: this replaces the two library releases of §10. A team already in `cc1-xwing` stays there whatever the setting.

### 6. The PIN, without a protocol change

A stolen database, the OPRF public key (in client code) and a quantum computer give the OPRF private key, then PIN guesses offline. No standard post-quantum OPRF exists. Mixing a server secret into `pinKey` would need a new wrap format and every user's PIN.

Instead, a server duty: **encrypt PIN wraps at rest with a symmetric key kept with the OPRF keys, outside the database.** The attacker who has the database lacks the wraps. It covers existing accounts at once. Backups, archived wraps and response logs count as copies.

Without this duty, an account with a PIN has a quantum path to all its teams: PIN wrap, account key, member keys, then the derived X-Wing key. Two limits remain with it:

- A copy of the PIN wrap taken **before** the duty was in place keeps that path open, until the account runs `secureAccount` with a new PIN, which changes the account key and every team's keys.
- Someone with the account's session is served the wrap. Mixing a server secret into `pinKey` has the same limit: one evaluation returns the secret.

## Cost

Calculated JSON sizes, 36-byte ids:

| Members | Open a team, cc1 | Open a team, `cc1-xwing` | History, 100 versions, cc1 | `cc1-xwing` |
| --- | --- | --- | --- | --- |
| 20 | 17 KB | 45 KB | 0.8 MB | 3.5 MB |
| 50 | 42 KB | 110 KB | 1.8 MB | 8.5 MB |
| 100 | 83 KB | 218 KB | 3.5 MB | 17 MB |

Opening doesn't fetch `member-kem`, so it grows by the seals alone. CPU, desktop Chromium: 0.28 ms per seal, 0.35 ms to open one. No new dependency: libsodium-wrappers-sumo 0.8.4, already installed, has X-Wing, and matches the three vectors of draft-connolly-cfrg-xwing-kem-11.

## What it doesn't stop

- **A malicious server can delay the switch** by hiding one `member-kem`: the team stays in `cc1`, reported. It can also serve a client with no anchor above the switch a chain cut before it. The claim is full against a data thief (A1), and against a malicious server (A2) only for versions written in `cc1-xwing`.
- **Everything recorded in `cc1`** stays exposed: earlier versions, their items, and `cc1` inboxes. For a sensitive old secret, change the secret itself.
- **A recorded transfer** (§3.8) is an X25519 seal holding the seed. Its channel must stay on the device.
- **Traffic recorded in transit** is TLS's to protect: use a hybrid key exchange (X25519MLKEM768).

## Gate

| Change | Class | Product cost |
| --- | --- | --- |
| The suite, its seal and label prefix | Small | None |
| `member-kem`, derived and self-published | Costly by surface (one record type), no state | Integrators: store one more public record type, with one creation rule |
| Team switch, one chain rule | Small: one check, one reconcile trigger | Users: a member who never returns keeps the team in `cc1` until removed; reported |
| Inbox hash link | Small: one argument, one link prefix, one `takeLinkKey` kind | Integrators: serve the inbox public key to the submission page |
| `postQuantum` setting | Small | Integrators: turn it on after rollout |
| PIN wraps encrypted at rest | None in the protocol | Integrators: a duty the post-quantum property depends on for accounts with a PIN |

**Answers:** TH-32, a one-actor threat (A1 or A2 alone).

## Left out

| Left out | Why |
| --- | --- |
| ML-DSA | Nothing recorded today depends on it; it would add about 8 KB per member |
| Mixed rosters | One `cc1` seal exposes the team key, so they add rules and protect nothing |
| X-Wing for transfers (§3.8) | Never stored, and the channel must stay on the device |
| Separate sealed keys, key commitment | Only pays off above about 100 members |
| Re-encrypting old items | Can't help against a copy already taken |

## Rollout

The user's decision (2026-12-25): a branch not merged for now, one to two months or more of revising and experimenting, and `cc1` as the default after the merge too, until they decide otherwise. The stages below are the proposed way to do it.

| Stage | Where | What | Leaves when |
| --- | --- | --- | --- |
| 1. Draft, one to two months at least | `feat/quantum-ready` only | Writes `cc1-xwing-draftN`; test teams and test data only; tried in a test environment from a local build, never an npm release | The freeze conditions of §15.7 are met, and two clean reviews, one `adversarial` |
| 2. Freeze and merge | `main`, a minor release | Final id, frozen vectors, `postQuantum` off. **From here the format is read forever** | Every client in use runs this release |
| 3. Pilot | One integration, a few of its own teams | `postQuantum` on for them | A month with no incident |
| 4. Opt-in | Any integration | The setting is documented | The user decides |
| 5. Default | A **major** release | `postQuantum` on by default. Major, because integrations must first store `member-kem` and encrypt PIN wraps | — |

`cc1` is never removed: old records keep needing it.

**Keeping the branch cheap:**
- Rebase it on every release of `main`.
- Refactors that change no behaviour (labels per suite, suite passed explicitly) go to `main` as their own small pull requests.
- The spec stays in §15 until the freeze, so `main`'s edits to other sections don't conflict.
- Security fixes land on `main` first, then arrive by rebase.
- If stage 1 is still open after three months, decide again: freeze, narrow, or drop.

At the freeze, §15 stays its own section and loses its draft label: folding it in would scatter "if this suite" conditions through text that is clear today. The tables of §3.5, §4, §11 and §13 gain a short row pointing to it, §10 and rule 1 of `AGENTS.md` ("writers use the newest") are reworded, and the `add-algorithm-suite` skill is updated.

## Steps

1. **Spec (done, 2026-12-25):** D-72, SP-28 (deferred), TH-32, key hierarchy, protocol §15 and three labels.
2. **Vectors (done, 2026-12-25):** X-Wing (draft-11), the seal, `member-kem`, a chain that switches, a `cc1-xwing` inbox and submission.
3. Suite, labels per suite, `member-kem`, readers.
4. Publishing, the switch, `reconcile`, the overview.
5. Inboxes and submissions.
6. Formal model: the chain with `member-kem`, and a run where every X25519 key is revealed.
7. Security tests on both suites; with the setting off, today's vectors and records unchanged; no X-Wing key derived from a wiped seed.
8. `adversarial` review with fresh-context reviewers.

## Execution notes

**Step 2, vectors (2026-12-25).** `cc1-xwing.draft1.json`, from a generator that uses only libsodium (`test/vectors/generate/cc1-xwing.mjs`, with the X-Wing draft's own vectors in `xwing-draft-11.json`).

- `test/compatibility/cc1-xwing.vectors.test.ts` checks it with a second X-Wing, built from Node's ML-KEM, SHA-3 and X25519 (OpenSSL), and with the library's encoder. No new dependency. The X-Wing half needs Node 24.7 or later and is skipped below; the payloads and signatures are checked on every version.
- Twelve values were changed one by one; each change was caught.
- Not replayed by the library yet: the error codes of the refused records, chains and links wait for the readers (step 3).

**Step 3, suite and readers (2026-12-25).**

- `cc1-xwing` is `cc1` with its seal replaced: a suite may carry a `kem`, and `blocks/seal.ts` then encapsulates and reuses `wrap`. The id stays `cc1-xwing-draft1`.
- The library replays the draft vectors, refused cases with their exact code and reason; `linkRefused` waits for step 5. Samples, downgrade tests and fuzzing now run with the team's records in either suite.
- Proven by breaking it: the never-back rule, the submission's suite, the hashed seals, the types allowed in the suite, the `member-kem` signature.

**Step 4, publishing and the switch (2026-12-25).**

- `postQuantum` in `Settings`; `member-kem` in the store port and the testing store. Keys are published with new member keys, and when the vault opens or exports a team, best effort.
- Whether a version fits 384 KiB is computed before anything is sealed (`versionFits`), so `reconcile` doesn't rotate for nothing in a team that is too large.
- A re-key whose post-quantum key disappears between the plan and the rotation drops that approval, like keys replaced meanwhile (D-64).
- `test/security/post-quantum.test.ts`; the reconcile property covers the switch. Proven by breaking nine rules; one, the approval dropped in the race, had no test and got one.

**Step 5, inboxes and submissions (2026-12-25).**

- `createInbox` takes the suite of the version it writes under, read with it, so the retry of §7.4 follows a switch that happens meanwhile. `"3"` links, `beginSubmission(…, publicKey?)` and `takeLinkKey({ kind: "inbox" })` as in §15.4; the vectors' refused links are replayed.
- Proven by breaking the hash check, the suite an inbox takes, the refusal of a missing key, and the refusal of `"3"` on other pages.

**Step 6, formal model (2026-12-25).** `formal/post-quantum.spthy`, a model of its own: `chain.spthy` has one kind of seal, and here every X25519 key is public from the start. Seven lemmas as expected, five mutations caught. Two versions per team at most; three didn't finish.

**Step 7, security tests on both suites (2026-12-25).**

- `npm run test:post-quantum` runs the whole security project with the setting on, in CI too. 25 of 528 tests failed at first, none for a defect: submissions that need the served key, helpers that opened `cc1` seals only, a thief who didn't publish a `member-kem`, and tests about `cc1` itself. The helpers now follow the team's suite.
- The recorded-data attacker of SP-28, and its control on a team that never switched.
- The key-lifetime sweep watched `cc1`'s functions only, so it would have missed a wiped key used in the new suite: it watches both.
- With the setting off: every released vector replays unchanged, and no record or request names the suite.

**Step 8, adversarial review (2026-12-25).** [Review 095](../reviews/095-adversarial-post-quantum.md), two fresh-context reviewers.

- Nobody alone reads content or gets a key. A stolen owner key could block honest rotations: fixed, with three smaller defects and the spec's gaps.
- Accepted, both in the ledger: an item written at the moment of the switch opens from its refused `cc1` write; a thief's or invalid `member-kem` costs a member a re-key.
- About 20 rules had no test. Each has one now, proven by breaking the rule again.
- Before the freeze: one more clean review in another mode, a cryptographer's reading of the derivation, real browsers and phones, and the final X-Wing standard.
