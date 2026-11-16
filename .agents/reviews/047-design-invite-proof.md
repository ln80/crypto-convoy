# Review 047: design, owner-delivered invite links and a join proof

Mode: `design`, with a fresh-context reviewer. Scope: whether invites that never pass through the server (the owner's client adds the fragment to a bare link the server returns, and the owner shares it) should become part of the contract, and whether the fragment should also carry crypto material that closes the owner side of TH-04. Three depths were reviewed: (1) contract only, (2) `joinTeam` requires an anchor, (3) a join proof in the fragment (D-32's idea). At `ceb940c`, with doconvoy at `cc01c5c4` (`feat/e2eev2`). Read only.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (781 tests). Ledger: no open finding; stop rule 2 of 2 (040, 041); review 046 found nothing.
- **The proposal against doconvoy.** Option 1 is already shipped there: since `a7860107` (plan 127 item 9) every invite is link-only. `create_invite` returns a bare `https://app.<domain>/invite/<token>`, emails nothing, and `send_invite` refuses; the owner's client appends `#anchor=…` (`withInviteAnchor`) and the owner shares the link on their own channel; accepting needs the invitee signed in with the invited email. The anchor code became optional for these joins. doconvoy's `CONTRACT.md` (Invitations) names what stays open: "at approval, the owner trusts the joiner's keys as the server shows them (AS-06, D-11). A join secret in the fragment would close it".
- **The anchor's path in doconvoy** (`features/Encryption/invite-anchor.ts`, `api/auth/client.go` `makeEstablishSession`): finding A.
- **The owner side of TH-04 today.** A first join carries no proof: `recoverySignature` is "only on a re-key" (§4.2), and the overview's proof is `ProofKind = "recovery" | "none"` (`src/team/membership.ts:20`). So the owner sees the same `awaiting-approval`, proof `none`, for the joiner's real keys and for keys the server published under the joiner's account, or served the owner alone (a split view, TH-38). The anchor code compares the team, not the keys (`integration.md` §Invites). Shown from the code, not by a test: finding B.
- **D-32's reasons**, against an integration whose links never pass through the server: finding C.
- **Each option's delta**, per the [complexity budget](../guides/direction.md#complexity-budget): below, and finding D for the recommended design.
- **Not checked:** whether doconvoy's sign-in pages (`app/login#invite=…`, a sign-up with a login code, any external identity provider) keep the fragment on every path; the browsers' handling of a `Location` with and without a fragment beyond the standard (RFC 9110 §10.2.2: a fragment in `Location` replaces the request's); the course (`learning/course`).

## The three options

| | 1. Contract only | 2. Anchor required | 3. Join proof |
| --- | --- | --- | --- |
| Closes | The joiner side of TH-04: no forged team at join | Same as 1; also an integration that forgets the anchor | Also the owner side: keys the server shows instead of the joiner's (B), and TH-37's first join by a session thief without the link |
| Leaves open | The owner side (B); a server on the anchor's path (A) | Same; the library still can't tell who delivered the anchor | A server on the anchor's path (A); a leaked link (TH-43 returns) |
| Library enforces | Nothing: no client can tell which channel carried a link | Presence only | The proof: the server can't produce it without the link |
| Delta | Text | One branch removed, breaking API (`anchor` required), D-59's re-join without an anchor gone | See D |
| UX | No server-sent invitation with a working link; the owner shares each link | Same | Same; plus a link about 150 characters longer |

Option 2 adds nothing a contract can't: an anchor the server wrote passes the check like an owner's. It only catches an integration that forgets the anchor, and it removes the re-join path for an existing member (D-59), which needs one. Not recommended.

Option 1 is the right contract default, already met by doconvoy. The library's text already makes it a duty with the anchor code as the alternative (`integration.md` Duties, §Invites); finding A adds one sentence.

Option 3 is the only one that removes a threat rather than move it, and the only one the library itself checks. D says how cheaply.

## Findings

### A. In doconvoy, the server answers a redirect on the anchor's path, so it can replace the anchor

- **Kind:** forgeable input (integration). **Severity:** medium (one actor, the server, through an integration choice: it presents a forged team at the join, and the joiner then writes under a key the server holds). **Actors:** A2. **Disposition:** fix in doconvoy; correct the library's text.
- **Where:** `frontend/app/src/features/Encryption/invite-anchor.ts` (header comment): the anchor reaches the workspace page through "`…/_auth/establish?token=…#anchor=…`, whose redirect has no fragment of its own, so the browser carries this one". `api/auth/client.go`, `makeEstablishSession`, ends with `c.Redirect(http.StatusFound, secrets.AppUrl(workspace.Slug, ""))`. A browser keeps the request's fragment only when `Location` has none; a server that adds `#anchor=<forged>` to `Location` replaces it. The server can't read the fragment, but it can write it.
- **Evidence:** read (code path quoted). The page then calls `joinTeam` with the forged team's anchor (`holdInviteAnchor`, `takeInviteAnchor`); the joiner verifies the forged chain from it, as §6.4 says for any anchor.
- **Fix (doconvoy):** join where the link landed, before any server redirect: the invite page is on the vault's origin (`app.<domain>`), so it can call `joinTeam` with the anchor there, then hand off to the workspace. Or keep the anchor on that origin (the vault frame's storage), never in a URL the server redirects. Cost: one screen moves the join earlier; no library change.
- **Fix (library text):** `integration.md` §Invites and the Duties row: "outside your server" includes every redirect your server answers on the link's way to `joinTeam`: a `Location` with a fragment replaces the link's. Same for repair anchors and inbox links (TH-21). Edit only.
- **Second path, same fix:** doconvoy joins without an anchor when none is held (`core/team.ts:216`, `bridge/vault-host.ts:380`: `anchor === undefined ? {} : { anchor }`), and the anchor code is optional for link-only invites. A fragment lost on a sign-in path, or an accept with no link, is then a silent first contact. Fix: refuse to join without a held anchor, or require the code for that join.

### B. A server that substitutes a joiner's keys is seen by no one, only the join stalls

- **Kind:** residual (accepted, TH-04's second bullet), restated with its real reach. **Severity:** medium (one actor, A2, no integration error; the owner seals every later version to the server; noticed only as a joiner who stays `pending`). **Actors:** A2. **Disposition:** decision (C, D).
- **Where:** TH-04, Attack: "give an owner its own keys in place of a new member's keys"; AS-06: "the check confirms the request, not the keys the server shows". The anchor code doesn't cover it (it hashes `inviteAnchor()` only), and doconvoy's link-only invites don't either (`CONTRACT.md`, Invitations, last bullet).
- **Evidence:** read. `ProofKind` (`src/team/membership.ts:20`) has no value for a first join; `foreign-member-keys` (`src/account/vault.ts:485`) is reported only to the joiner's vault, and only if the server serves it the substituted record or the version that seals to it, which a server running this attack withholds. The joiner sees `pending` forever; the server reads every version from the approval on.
- **Why it matters now:** with the joiner side closed by option 1 (or the anchor code), this is the main path a server alone has to team content in the one integration: one join is enough, and every team admits members.

### C. D-32's reason for deferral no longer holds for an integration whose invites never pass through its server

- **Kind:** residual whose premise changed (decision text). **Severity:** low (text). **Disposition:** correct with the decision on D.
- **Where:** D-32, "Why deferred": "when the integration's own server delivers the invite (the usual case), the proof shows only that the joiner held a link the server also saw, so it stays a hint". doconvoy, the one integration, made link-only invites the only kind. For such a link, the proof shows the keys were made by whoever holds the owner's link: that is what the owner needs to know.
- D-32's other reason, cost ("a record type, a link format, three labels, single-use rules"), stays, but D's design needs no record type.

### D. A record-free join proof closes B with no remembered state and no new root

- **Kind:** hardening (fix for B). **Severity:** medium (B's). **Disposition:** decision needed: a protocol change before the vectors freeze.
- **Design (smallest found):**
  1. **Invite (owner).** The owner's client generates an invite key pair (Ed25519, 32-byte seed) and signs a **ticket** with its member signing key: `sign(memberSigningKey, label("invite-ticket"), teamId, issuer accountId, bytes invitePublicKey)`. The link fragment carries the anchor, the seed and the ticket's signature (one link value, a new prefix; about 150 characters).
  2. **Join.** `joinTeam(teamId, { anchor, invite })`: the joiner's `member-keys` record gains an optional `invite` field: `{ issuer, invitePublicKey, ticketSignature, proof }`, `proof = sign(inviteSecretKey, label("member-keys-invite"), keysPayload)`. The seed is wiped after signing.
  3. **Approve (owner).** The overview's proof gains `invite`: the ticket verifies with the signing key of an owner in the current owner list (§4.5), and `proof` verifies with `invitePublicKey` over the record's keys. Any owner can check it, from public records; a member can't forge it (no seed); the server can't (it never sees the seed). Two accounts proving with one ticket are reported (a warning), not refused.
  4. **Approval stays human** (D-31): `reconcile` never approves an invite-proven join. The integration shows "joined with Alice's invite" and needs no code comparison for it; an unproven join keeps the anchor code (AS-06).
- **What it closes:** B for every join whose link the server never saw, and TH-37's first join (a session thief publishing keys under an invitee who hasn't joined, without the link). It doesn't close A (a server that rewrites the fragment swaps the seed too: the join then shows unproven to the real owner, so the substitution is seen, but the joiner may have joined a forged team), nor re-keys (the recovery proof does), nor repair anchors (D-54).
- **Inputs and who controls them** (forgeability):
  - the ticket and invite public key, in a public record: anyone can copy them; useless without the seed;
  - the seed, in the link: the owner, the joiner, and anyone the link leaks to (TH-43 returns: admission still needs an owner's click, and in doconvoy the invited email's sign-in);
  - the `invite` field's absence: the server can strip it (not forge it), which shows the join as unproven; the integration must then treat it as today's unproven join (anchor code). That is the one branch the design adds, and it fails to the current behaviour, not to trust.
- **Delta and class.** One optional field in `member-keys` (layout not yet released: no new version), one link value prefix, two labels, one proof kind, one warning, one optional `joinTeam` argument and one owner method (`createInvite()`). No remembered state, no new root (the ticket hangs off the owner list the chain already authenticates), no new failure that needs a human (no expiry in this design; an expired invite would be one). Class: **small** by state and roots, **costly** by surface: the budget allows it only for a one-actor finding with the user's decision, which B is. It could retire: the anchor code for proven joins, AS-06's human check for first joins, TH-04's second bullet and TH-37's first-join residual for link-only integrations, and D-32 (replaced).
- **Simpler alternative, no protocol change** (this session and the fresh-context reviewer reached it separately): a **join code** in the integration guide: the anchor code's recipe over the anchor and the joiner's `keysHash`. The joiner's client shows the code of its own keys, the owner's the code of the handle it is about to approve; equal codes authenticate both the team and the keys. It closes B with no protocol change, at the price of a human comparison on every join, which link-only invites otherwise no longer need.
- **Alternatives rejected:** D-32 as recorded (a team record wrapping the secret under the team key: a record type, and every member can read the secret and prove joins for anyone); a secret derived from the account key or the owner's member keys (no record, but only the issuing owner can verify, the check needs the vault, and it reuses keys across purposes).

### E. The integration guide says the anchor code closes the join; it closes the joiner's side only

- **Kind:** overclaim. **Severity:** medium (a guarantee the integration relies on: doconvoy made the code optional for link-only joins on its strength). **Actors:** A2. **Disposition:** correct the text. Found by the fresh-context reviewer.
- **Where:** `integration.md` §Invites: "Close the join with an **anchor code**", and "equal codes mean both hold the same chain". TH-04's disposition: "A joiner whose invite anchor travelled outside the server isn't exposed at all": true of the joiner, not of the owner approving them (B). AS-06 states the limit; neither sentence does.
- **Fix:** both sentences say what the code (or an owner-delivered anchor) covers: the team the joiner sees, not the keys the owner approves (B, TH-04's second bullet). If D is adopted, the guide points to the invite proof for that side.

### F. `takeLinkKey()` destroys an invite anchor

- **Kind:** spec → code. **Severity:** low (needs an integration that uses it for invites; the natural fallback, a join without the anchor, is a silent first contact). **Disposition:** fix (small) or correct the text. Found by the fresh-context reviewer; read.
- **Where:** §3.5 presents `takeLinkKey()` after the three link values, anchors included. `src/browser/take-link-key.ts:21-22` removes the fragment, then `decodeLinkKey` (`src/encoding/link.ts:28`) requires exactly 32 bytes and throws `MALFORMED_RECORD` for an anchor, which is a `u32` and a hash.
- **Fix:** either `takeLinkKey` takes the expected kind (`"key" | "anchor"`), or §3.5 and the doc comment say it reads keys only. With D, the invite value needs the same helper.

### G. Text: §6.4, re-joins and `scope.md`

- **Kind:** stale text. **Severity:** low. **Disposition:** correct the text. Found by the fresh-context reviewer; read.
- §6.4 step 2, "If the account already has keys for the team, the vault only checks the anchor, if given": the code always verifies from the anchor, the vault's anchor and the bundle's floor (`src/account/vault.ts:519-522`), so it can throw `TRUST_FAILURE` with no anchor given; `roots.length > 0` is always true there since D-66 requires the floor.
- §6.4 and D-59 say to re-join an existing member with `joinTeam` and an owner's anchor; that makes unproven keys (no phrase), while `rekey(teamId, { phrase, anchor })` (§6.8) is the proven repair for the same case. Point to `rekey` first.
- `scope.md:143`, "or a device with nothing stored": since D-48 and D-66 such a device starts from its wrap's floor; it is a first contact only when no wrap is served (the re-join case).
- `protocol.md:964` ends "(D-53).4).": a stray "4)".

### Reviewer candidates not kept

- "An unanchored join is silent" (`joinTeam` returns nothing either way): the integration knows whether it passed an anchor, so it can show the join as unverified itself. Kept only in doconvoy's form (A, second path).
- "Option 3 changes a signed public format, so it needs a new `v`" (as D-48 rejected for the floor): nothing is released yet (§13), so an optional field is added in place; D-48's other reason (it shows every member's join point) doesn't apply to an invite field. After the first release it would need a new version.

## Edit-only findings

- A (library text): the redirect sentence in `integration.md` §Invites and the Duties row.
- E: the anchor code's reach, in `integration.md` and TH-04.
- G: §6.4, D-59's re-join pointer, `scope.md:143`, the §12 typo.
- F, if taken as text: §3.5 and the doc comment say `takeLinkKey` reads keys only.

## Product cost of D

- **Integrators:** `team.owner().createInvite()` replaces `inviteAnchor()` for invites; `joinTeam` takes `invite`; the overview's proof kind gains `invite`. doconvoy: `withInviteAnchor` carries the invite value instead, `takeInviteAnchor` reads it; the approval screen drops the code for proven joins.
- **Users:** none new; fewer code comparisons.
- **Reach:** unchanged; stateless devices verify from public records.
- **API:** additive; `inviteAnchor()` stays for repair codes.
- **Freeze:** a protocol change resets the stop rule's count: a `change` review after the plan and one `adversarial` review before the freeze again.

## Recommendation

1. **A:** fix in doconvoy (join on the invite page, before the handoff) and add the redirect sentence to the integration guide. Edit-only, now.
2. **B–D:** adopt D's record-free join proof before the vectors freeze, through `protocol-change` (a decision replacing D-32, §4.2, §6.4, §6.9, labels, vectors, SP-04 or a new property, TH-04, TH-37, TH-43). Reason: B is one actor alone, which the action rule fixes; the design adds no state and no root; the UX cost (owner-shared links) is one doconvoy already pays; and after release the same field costs a new record version. If the freeze matters more than B, take the join code instead: no protocol change, one human comparison per join.
