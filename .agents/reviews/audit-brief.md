# External audit brief

Where an external audit of crypto-convoy should spend its time: the areas the project's own checks covered least. Kept by the [protocol-review](../skills/protocol-review/SKILL.md) workflow. A review that leaves an area unchecked, or a model that leaves a case out, adds it here; an area an audit or a deeper review covers leaves, with where it was covered.

**Status:** no audit engaged (2026-11-29). By the user's decision (2026-11-29), 1.0.0 is released before an audit, as the README and SECURITY.md state, and the vectors freeze with it (§13). The audit stays open and welcome: a finding after 1.0.0 is fixed with a new record or suite version, readers first. Independent reviewers start from this file, guided by the README's "Reviewing crypto-convoy". Freeze candidate since reviews 075 and 076; the formal models were re-run and extended by plan 044 (review 082).

## What the project has already checked

So an auditor can weigh it, not repeat it:

- **Spec consistency:** `npm run check:spec` (labels, ids, § references, vectors, traceability, errors, retired wording).
- **Tests:** unit, property and compatibility projects; one adversarial test file or more per security property, required by the traceability test; frozen vectors from independent generators (`test/vectors/`); a bounded, opt-in fuzz project over record parsers (`test/fuzz/`).
- **Formal models:** Tamarin models of the transfer (§3.8), the team key chain and roster seals (§4.5, §6.x) and the recovery proof (§4.2, §6.8), with the accepted attacks found as traces and each check guarded by a mutation (`formal/README.md`).
- **Reviews:** 42 reviews in five modes (`.agents/reviews/`), with every finding and accepted risk in the [ledger](ledger.md) and the [forgeability table](forgeability.md). All were run by AI agents; the `adversarial` ones by a reviewer with a fresh context. **No human cryptographer has reviewed the design or the code.** That alone is reason enough for the audit.

## Focus areas

Ranked by what a flaw would cost and how little it was checked. Each names the reviews that left it out.

### 1. The `cc1` suite and libsodium use (highest)

Review 052 read it line by line with edge-case tests (no attack found); review 083 again, with `stream.ts` (a phrase's case, 083 A, fixed). Left: whether `crypto_pwhash` at the 1 GiB bound can throw an allocation error in a browser's WebAssembly heap that escapes as an untyped error (D-23).

`src/suites/cc1/` (`sodium.ts`, `small-order.ts`) and `src/blocks/`: strict Ed25519 verification, the low-order point lists, the POPRF and its DLEQ proof (§5.1), sealed boxes with context (§3.2), `wrap` (§3.1), randomness, key wiping. Every review that touched it read only through its interface; none read it line by line (reviews 013, 016, 019, 022, 025 and 037 list it under "not checked"). The vectors pin outputs, not edge cases: no Wycheproof-style suite runs against it.

### 2. Parsers, canonical encoding and the validation order

`src/encoding/` (canonical, JSON, base64url, link values) and `src/records/`: the canonical encoding of §1, the bounds of §2, and the validation order of §8 (shape, then version and suite, then crypto, failing closed). Reviews spot-checked them; the fuzz project is bounded and opt-in. A parser accepting two encodings of one value, or reading past a bound, breaks rule 3 or rule 4 of `AGENTS.md`.

Review 073 (`adversarial`, lens on this area) fuzzed base64url, every record envelope and field mutations of `member-keys` and `team-key-version`: no second encoding accepted, §8 order held. Left: OPRF and PIN key parsing.

### 3. The content layer (§7)

`src/content/` and `src/blocks/stream.ts`: chunked streams, drafts, items and parts, inboxes and submissions, link shares and `link-client.ts`. Unchanged since review 015; `stream.ts` and the drafts were never read line by line (reviews 006, 009, 011, 013, 015, 019, 022, 037); no formal model covers it (out of plan 027's scope). Truncation, chunk reordering, a final-chunk flag, a part moved between items, and partial plaintext on failure (rule 5) are the questions. Review 063 read the streams and drafts with throwaway tests (truncation, reordering, final chunk, moved parts: sound) and found a draft sealing twice under one or a wiped key (063 B); Review 065 found a streamed part encrypted under a wiped (zero) key after `discard()` (065 B); review 067 found writes sealed under a zero key when `close()` or a reload wipes the cached team key mid-write (067 B): key lifetimes across awaits are a question for the audit; review 069 found the same for the account key (`lock()` mid-call, 069 A) and for a part stream started before `close()` (069 B); review 083 read `stream.ts` and `cc1` line by line: sound, one hardening fix (083 B). Since review 045: `inboxLinkKey` (D-67) reads a stored `inbox` record to show its link again; review 045 checked what the server alone can do with it, not the content layer around it. Per-share keys (D-71, §4.12) are `records/share.ts`, `openShare` and `shareItem`: reviews 089 to 092 (092 `adversarial`, one fresh-context reviewer); no formal model.

Review 071 (`design`, plan 040): with a zero-key guard installed, race sweeps of `close()` and `lock()` found no all-zero key reaching the suite; plans 038 and 039's copies and holds close today's races. Left: stale (non-zero) keys used after `close()` or `lock()` by design, and secrets that live on after `close()` (bundle signing and encryption keys), which no zero check sees.

### 4. Roots and rollback (D-50, D-52, D-54, D-66)

Review 049 B: a removed owner with the server forks the chain for clients rooted below the removal (invites made before it, devices served an older floor): accepted; an auditor should check no other path roots a client below a removal it already verified. Review 061 D found one, fixed in plan 035: invites and anchors made in a stale context now catch up first.

`src/team/anchors.ts`, `load.ts`, `chain.ts` and the vault's floor writes (`src/account/`). The most amended area of the protocol: D-54 and D-58 are the decisions the ledger cites most, and reviews 035, 037 and 041 each found something here (037-D, 037-E and 041-A are accepted). The formal chain model does not cover it (review 042 C): it keeps one anchor per member, with no floor, local anchor or vault anchor. Review 044 checked the floor rule's text (one current statement, D-54) and the roots after D-66 (five), not the code paths. Questions: can any actor alone write a root, move a floor down or sideways, or make a new device or a receiving context start from a chain the account never verified?

Review 073 (`adversarial`, lens on this area) found no one-actor root write, and a combined one resting on a wrong premise: the account's floor lags behind its own owner change until the vault opens the team (073 D), and re-key and join leave out the local anchor as a root (073 E).

### 5. Recovery, `secureAccount` and re-keys (§5.6–§5.11, §6.8, D-49, D-56, D-58–D-60)

`src/account/recovery.ts`, `rotation.ts`, `member-custody.ts` and `src/team/membership.ts`. Amended often (D-56, D-58, D-60), and the flows are long: rotate, re-key every team, report failures, retry with an old phrase. The recovery model covers the proof, and `own-rekey.spthy` an owner's own approvals (the proof derived, the newest-bundle check assumed, review 082 B), but not freshness (review 042 D): that `reconcile` never approves earlier proven keys again rests on `proofOf`'s version check alone; three formulations didn't terminate (plan 044, review 082). Partial failures (one team's re-key failing mid-way) and what each leaves for an attacker are the questions. Review 067 A found plan 037's answer to it steerable by the server both ways. Review 065 A found it again for a proven re-key copied while pending: the recovery proof shows who made a bundle, not that it is the account's newest, and `secureAccount` re-wraps pending bundles. Review 063 A found the same gap through the bundle list: a server hiding the newest wrap and keys after `secureAccount` makes a thief's re-wrapped bundle the session's newest; plan 036 makes `reconcile`'s own approvals need the recovery proof. Review 061 A and B found two more freshness gaps, fixed in plan 035: an owner's own approval of an older bundle its session still held, and an `outdated` account's retired keys. Review 057 A confirmed the freshness gap: the owner's own approval and a human approval had no version check, so a server hiding the newest records rolled an account back to retired keys. Since 1.1.0, `unlockWithPhrase` (D-70) opens the recovery wrap with no device or PIN, for reading records offline (reviews 085, 086): whoever holds the records chooses the version and wrap the vault reads, and only the local stores, if any, remember a newer one; what an old copy of the records still opens (085-B) is the question.

### 6. Races between devices

Concurrent rotations, `reconcile` racing a re-key, two devices re-keying, `STALE_VERSION` and its single retry (§6.6, §6.9, D-64). Listed as not checked by reviews 013, 016, 022, 025, 037, 038 and 040; the tests use one in-memory store and serialised calls. Review 059 found two more: a rotation acknowledged but not stored (A), and a context writing below its device's anchor (B). Review 057 B found the first: two contexts' read-then-write of a local anchor, steered by the server's latency; the same shape on the vault anchor and the account version was read, not reproduced.

Review 073 (`adversarial`, lens on this area, a harness holding and failing chosen commits) found an account rotation archiving what other devices write at the old version meanwhile: credential replacements undone, teams lost (073 C); a stored rotation reported failed (073 B). Two owners rotating one version held. Left: Web Locks in a real browser, more than two contexts, three-owner conflicts.

Review 087 covered `warnings()` racing one write on another device (a re-key, `secureAccount`, a phrase replacement) before each of its requests: never a false `foreign-member-keys`. Left: a store whose lists lag behind its writes, and a leave and rejoin during the call.

### 6b. Suite binding

Review 059 G: `v` and `suite` are bound by no signature, AD or record hash; payloads carry the protocol label and the chain's record hash excludes `suite`. Harmless with `cc1` alone; an auditor should check the binding a second suite will need.

Review 095 (`adversarial`) covered it for the post-quantum draft: `cc1-xwing` has its own label prefix, which binds every payload, and no confusion between the suites was found. Left, for a cryptographer: the X-Wing secret derived from the Ed25519 seed (§15.2), X-Wing being an unfinished standard, and ML-KEM's checks and side channels inside libsodium. Left out of `post-quantum.spthy`: refused writes (095 B) and availability (095 A, C).

### 7. The browser adapter in real browsers

`src/browser/`: IndexedDB key store, `take-link-key.ts` (link keys from the URL fragment). Tested in Node with a fake IndexedDB only. Questions: non-extractable storage, what survives a cleared site, the fragment's exposure (history, referrer, extensions). Review 057 D: a non-extractable key's bytes likely sit in the profile's files, and `replaceState` likely leaves the fragment in the browser's history database; both need a real-browser check.

### 8. Side channels and memory

Constant-time comparisons, key wiping in JavaScript (copies the runtime keeps), error messages and timing that tell one failure from another (rule 6). Out of scope of every review.

### 9. Integration duties

What the protocol leaves to the integration (`docs/scope.md`, the integration guide): an authentic channel between contexts (D-29, TH-49), invite links delivered outside the server (TH-04; `invite.spthy` takes it as an authentic, secret channel, `Deliver_by_owner_*`), the vault isolated from team sessions, ending other sessions before `secureAccount` (D-43). Questions: is each duty stated so an integrator can't miss it, and is any accepted risk acceptable only if the integrator does more than the guide says? doconvoy's `e2eev2` module is a sample integration to check against. Review 047 checked the invite path: a server redirect on the anchor's way (047-A); not checked: every sign-in path (login codes, an external identity provider) keeping the fragment.

### 10. Limits of the formal models

Review 081 re-ran every model (2026-11-28, all as expected) and listed what changed since plan 027 without a model. Plan 044 modelled two: D-68's owner side (`invite.spthy`: invite-proven keys come from the link, bound invites prove only their account) and owners' own re-keys (`own-rekey.spthy`: D-47 needs the vault's newest bundle and the phrase), each check guarded by a mutation. Review 082: the bound-invite lemma restated its restriction (a lemma over the signed binding added, with its mutation `MUT_BINDING_UNSIGNED`, 082-A), and the newest-bundle check is assumed, not derived (082-B). Left: freshness (review 042 D) is stated but not proven: the induction over held keys didn't terminate, nor a split into the bound's two cases (review 082); `own-rekey.spthy` bounds versions at three; and the account rotation of §5.7 has no model.

From `formal/README.md` and review 042: several owners per version (TH-38 without a stolen key), owner signing key replacement, owners as readers, team key secrecy beyond three versions, the `member-keys` check of a transfer, and owners' own re-keys (D-47). An auditor with Tamarin experience could extend the chain model; the models also rest on Tamarin's soundness and on the symbolic, ideal-primitive view.

### 11. Accepted residuals

The [ledger's residuals table](ledger.md#residuals): whether each acceptance holds, and whether two chain. Review 043 (`residuals`) checked every reason and revisit condition and the chains within each actor; an audit can start from its findings rather than redo them. It did not check doconvoy's OPRF key-id rotation or its restore authentication. The most consequential: TH-17 (one stolen owner key takes a team over, detection only), TH-20 (an injected script in the vault), TH-04 (first contact), TH-38 (split views, no key transparency).

## Out of scope for the audit

The product built on the library (doconvoy), the server's implementation (its contract is in scope, §9 above), PIN guessing beyond the OPRF's rate limit (AS-05), availability.

## Before an audit: cheaper steps

None replaces an audit; each narrows what it must find.

- **Wycheproof vectors** for Ed25519, X25519 and the sealed box against `cc1` (area 1). Deprioritised: a post-quantum `cc2` is planned once libsodium supports ML-DSA (the user's decision, 2026-11-28).
- **A longer fuzz run** of `test/fuzz/`, and fuzzing of the canonical decoder and link values on their own (area 2).
- **A second implementation** of the vectors: doconvoy's Go key store already reads some records; checking every vector there catches encoding ambiguity (area 2).
- **Line-by-line `change` reviews** of `stream.ts` and `cc1`: done in review 083 (areas 1, 3).
- **A race test harness** that interleaves two clients' calls on one store (area 6).
- **Funded audits for open-source security software** exist (for example OSTIF, the Open Technology Fund's Red Team Lab, NLnet's NGI funds); check their current terms: the library is published under AGPL-3.0-or-later, an OSI-approved license.

When an audit is scheduled, give the auditor this file, `docs/`, `src/`, `test/`, `formal/` and the ledger, and ask for findings rated with the [severity rubric](../skills/protocol-review/SKILL.md#severity-rubric).
