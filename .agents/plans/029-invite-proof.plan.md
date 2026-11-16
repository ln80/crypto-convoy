# Plan 029: invites carry a proof the server can't forge (D-68)

## Context

Review 047 (`design`) looked at invites the owner delivers, never the server. doconvoy already works this way since its plan 127 item 9: the server returns a bare invite link, the owner's client adds the anchor in the fragment, and the owner shares the link. The joiner then can't be shown a forged team. The owner still approves whatever keys the server shows under the joiner's account (047-B, TH-04's second bullet): a first join carries no proof, and the anchor code compares teams, not keys. D-32's reason for deferral ("the server delivers the invite, the usual case") no longer holds for such an integration (047-C).

The user decided (2026-11-16): adopt 047-D, a record-free invite proof, before the vectors freeze.

## Gate (hardening direction)

| Change | Class | Delta | Product cost |
| --- | --- | --- | --- |
| D-68 | Costly by surface, small by state: allowed for a one-actor finding (047-B, A2 alone) with the user's decision above | One optional field in `member-keys` (not released yet: added in place); one link value kind (an invite, prefix `1`); two labels; one proof kind `invite`; one overview warning (`invite-shared`); `owner.createInvite()` and `joinTeam`'s `invite` option. One new failure: an invite whose ticket no owner of the verified chain signed (`TRUST_FAILURE`, `bad_signature`, nothing written). No remembered state, no new root (the ticket is checked against the owner list the chain authenticates), no new fallback: a missing or invalid proof reads as `none`, today's behaviour. | **Integrators:** `owner.createInvite()` replaces `inviteAnchor()` in invite links; `joinTeam(teamId, { invite })`; the approval screen can skip the anchor code for an `invite`-proven join; the integration reads its fragment itself (`takeLinkKey` reads keys only). **Users:** fewer code comparisons; a new link when the owner who made it re-keyed or stepped down. **Reach:** unchanged: any owner checks a proof from public records. **API:** additive. **Freeze:** the stop rule's count goes back to 0. |

**Answers:** 047-B, a one-actor finding (the server substitutes a joiner's keys and reads every later version). **Retires:** D-32 (superseded), the anchor code for proven joins, AS-06's out-of-band check for first joins whose link never passed through the server, TH-37's first-join residual for a session thief without the link. **Accepted risk:** TH-43 returns: whoever obtains the link can make a valid proof (two actors with the server, or a leak); approval stays human, and a ticket that proves more than one account is reported.

## Design

### D-68

See [decisions.md](../../docs/decisions.md#d-68-invites-carry-a-proof-the-server-cant-forge).

1. **Invite (owner session).** `owner.createInvite()` draws a 32-byte invite seed (libsodium), derives an Ed25519 invite key pair, signs a ticket with the caller's owner signing key: `ticketSignature = sign(ownerSigningKey, "invite-ticket", teamId, bytes invitePublicKey)`, wipes the secret key, and returns the invite value: `"1"` + base64url(`enc(u32 version, bytes recordHash, bytes inviteSeed, bytes ticketSignature)`), the anchor of the current version followed by the seed and the ticket. The seed is never stored.
2. **Join (vault).** `joinTeam(teamId, { invite })`: decodes it; its anchor is a root like `anchor` (both may be given: the chain must contain both). After verifying the chain, the ticket must verify with the `signingPublicKey` of an owner in the tip's owner list, else `TRUST_FAILURE` (`bad_signature`), before anything is written. The member keys record gets `invite = { publicKey, ticketSignature, signature }`, `signature = sign(inviteSecretKey, "member-keys-invite", keysPayload)`. The seed and the secret key are wiped, on success and on failure. With keys already, the invite is only checked as an anchor, as today.
3. **Reader (owner).** The proof is `invite` when: the account holds no version (`awaiting-approval`), `invite.publicKey` is a valid Ed25519 key, the ticket verifies with an owner of the **current** version, and `signature` verifies over the record's `keysPayload`. Anything else reads as no proof; a proof never makes a record invalid. The overview reports which owner issued it.
4. **Shared tickets.** Two or more accounts whose records carry a valid proof under the same `invite.publicKey`: warning `invite-shared` with those accounts.
5. **Approval stays human** (D-31): `reconcile` never approves an invite-proven join; `rekey` never carries an invite.

### Edit-only (review 047)

- **047-A:** integration guide: "outside your server" includes every redirect your server answers on the link's way; a server-written fragment replaces the link's. doconvoy's fix (join on the invite page, refuse a join with no held anchor) is doconvoy's own plan.
- **047-E:** the anchor code covers the team the joiner sees, not the keys the owner approves (`integration.md`, TH-04, AS-06).
- **047-F:** §3.5 and `takeLinkKey`'s doc comment: it reads keys only.
- **047-G:** §6.4's key-holder check, the re-join pointer to `rekey`, `scope.md:143`, the §12 typo.

### Docs

- **decisions.md:** D-68; D-32 Superseded by D-68; D-11's Consequence and D-31 cite D-68 where they name joins.
- **threat-model.md:** AS-06, TH-04 (owner side, proven joins), TH-37 (first joins), TH-43 (applies again); index rows.
- **security-properties.md:** SP-24 rewritten and claimed; SP-04, SP-22 Limits cite it.
- **key-hierarchy.md:** the invite key pair (ephemeral, never stored).
- **protocol.md:** §1 labels `invite-ticket`, `member-keys-invite`; §3.5 the invite value; §4.2 the `invite` field, its checks; §4.11 note; §6.4; §6.5; §6.9 proof kind and warning; §12; §13 `invite.v1.json` and `link.v1.json`; §14.
- **scope.md, integration.md, using.md:** invites, the duty row, what a malicious server can still do.
- **retired-terms.json:** wording D-68 retires.

### Code (next step, after the change review)

- `src/encoding/link.ts`: `encodeInvite` / `decodeInvite`.
- `src/records/member-keys.ts`: the optional `invite` field, parse and checks.
- `src/team/owner.ts` (or where `inviteAnchor` lives): `createInvite()`.
- `src/account/vault.ts` `joinTeam`: `invite` option, ticket check, proof, wipe.
- `src/team/membership.ts`: `ProofKind` gains `invite`, issuer, `invite-shared`.
- `src/browser/take-link-key.ts`: doc comment (047-F).

### Tests

`test/security/invite-proof.test.ts` (SP-24): a proven join; keys the server published under the account (no proof); a proof copied onto other keys or another account; a ticket by a non-owner member, by a removed owner, by an owner who re-keyed; a stripped field reads `none`; a corrupted ticket refused at join with nothing written; a re-key carrying an invite isn't `invite`; one ticket used by two accounts warns; `reconcile` doesn't approve. Vectors: `invite.v1.json` (ticket, proof, invite value), `link.v1.json` gains invite values.

## Design review

[Review 047](../reviews/047-design-invite-proof.md) (`design`, fresh-context reviewer).

## Execution notes
- **Spec (2026-11-16).** D-68 added, D-32 superseded; TH-04, TH-37, TH-43, AS-06 and their index rows; SP-24 rewritten and claimed (Verification names `test/security/invite-proof.test.ts` and `invite.v1.json`, which the code step creates: the traceability test fails until then); key hierarchy (invite key pair, join lifecycle); protocol §1 (`invite-ticket`, `member-keys-invite`), §3.5 (`encodeInvite`, one kind per reader, server-written fragments, `takeLinkKey` keys only), §4.2 (`invite` field and checks), §4.11, §6.4 (invite, ticket check, key-holder check, `rekey` for re-joins), §6.5, §6.9 (`invite` proof, `inviteIssuer`, `invite-shared`), §12, §13, §14, the §12 typo; `integration.md`, `using.md`, `scope.md`; D-59's Consequence; `retired-terms.json`. `check:spec` passes.
- **Deviation from review 047's sketch:** no issuer field in the record (the reader finds the owner whose key verifies the ticket, and reports it as `inviteIssuer`); `invite-shared` counts any published record carrying the same invite key, so reuse after an approval is seen too; a server withholding a record hides that report (SP-24 Limit).
- **Next:** code and tests (steps above), then a `change` review; the stop rule's count is back to 0, so an `adversarial` review follows before the freeze.
- **Code (2026-11-16).** `encodeInvite`/`decodeInvite` (`src/encoding/link.ts`); labels; the `invite` field, `signTicket`, `ticketSigner`, `inviteIssuer` (`src/records/member-keys.ts`); `joinTeam({ invite, anchor })` with the ticket check against the verified tip's owners and wipes in `finally` (`src/account/vault.ts`); `owner.createInvite()`; `ProofKind` gains `invite`, `inviteIssuer`, the `invite-shared` warning, the snapshot's `ownerKeys` (`src/team/membership.ts`, `src/team/owner.ts`). Doc comments of `inviteAnchor` and `takeLinkKey` (047-F).
- **Tests.** `test/security/invite-proof.test.ts` (12); `test/compatibility/invite.vectors.test.ts` (17) over `invite.v1.json` from `test/vectors/generate/invite.mjs`; fuzz: the invite decoder and any `invite` field; the reconcile property test's snapshot gains `ownerKeys`; traceability counts 24 properties. Seven mutations, each caught; the anchor one only after the test asserted `chain_conflict` (the ticket check otherwise refused the forged team first).
- **Spec deviations:** §4.2: a non-Ed25519 `invite.publicKey` makes the record malformed (the code's rule for every signing key), not an absent proof; §13: `link.v1.json` unchanged, invite values live in `invite.v1.json` (the generator never overwrites a file).
- **Change review:** [048](../reviews/048-change-invite-proof.md): 048-A accepted (§6.9 text).
- **Left:** doconvoy (047-A: join on the invite page before the redirect, refuse a join without an invite, `withInviteAnchor` → `createInvite`, show `invite` proofs at approval); the learning course (`maintain-course`); an `adversarial` review before the freeze (count 0 of 2).
