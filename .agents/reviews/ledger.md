# Review ledger

Every review finding and every accepted residual, kept by the [protocol-review](../skills/protocol-review/SKILL.md) workflow. Reviews cite this file instead of repeating old findings. Severities before review 004 were set by hand, before the rubric.

## Stop rule

Freeze candidate when two reviews in a row, in different modes, at least one `adversarial` with a fresh-context reviewer, find nothing the [action rule](../guides/direction.md#the-action-rule) says to fix beyond availability, and no such finding is open. Availability-only fixes are still done, before the first release, but don't count. (Until review 013 the rule was "nothing medium or above"; from 013, findings accepted and documented, or text corrected, no longer counted; from review 037, availability-only fixes no longer count either; from review 076, by the user's decision (2026-11-28), neither do small fixes of findings that need two actors, an integration error or a window that closes by itself: the action rule permits those fixes, it doesn't require them. A one-actor finding, and a costly fix the user decides for a combined one, still count.)

**Now:** 0 of 2 since plan 029 (D-68) changed the protocol; before it, 2 of 2 covering D-66 (reviews 040 `change`, 041 `adversarial`). Formal models done (plan 027), every lemma as expected and every mutation caught, no attack beyond the accepted ones (`npm run check:formal`, `formal/README.md`). Review 042 (`change`, the models) found no protocol fix; its model and text edits (042-A to E) are done. Review 043 (`residuals`, the first) found TH-04's revisit condition met in doconvoy: closed with an anchor code the owner and joiner compare (integration guide), no protocol change; edits B to F done. Review 044 (`complexity`): every count level or down since review 039; no protocol fix; text edits 044-A to C done. Review 045 (`design`, D-67 `inboxLinkKey`, plan 028): no fix the action rule requires; 045-A accepted, B to E done; review 046 (`change`, plan 028) found nothing new. The freeze count stays 2 of 2: neither review found a fix the action rule requires. Review 047 (`design`, owner-delivered invite links and a join proof): 047-B is a one-actor residual (the server substitutes a joiner's keys), adopted as D-68 (plan 029), so the count is back to 0 of 2; review 048 (`change`, plan 029) found one low finding, accepted (048-A). Review 049 (`adversarial`, four fresh-context reviewers) found one one-actor finding (049-A, the server forges submissions) and small fixes (E–I): the count stays 0 of 2. Plan 030 accepted 049-A and B (D-69, TH-38) and fixed C to J; review 050 (`change`) found nothing. The count stays 0 of 2: 049 found a one-actor finding, accepted by the user's decision. Open findings: 047-A (doconvoy). Review 051 (`complexity`): counts level except plan 029's costly delta (labels +2, link kind +1, proof kind +1, warning +1, one human failure; §5–§7 +7%); text edits A to C done. Clean since 049: 050, 051. Review 052 (`adversarial`, three fresh-context reviewers) found fixes the action rule requires (052-A, C) and a decision (052-B): no freeze candidate. Plan 031 fixed 052-A to E and accepted F; review 053 (`change`) found nothing. Open: 047-A (doconvoy). Review 054 (`residuals`): three stale rows corrected, the history group at 15 rows; nothing to fix. Clean since 052: 053, 054. Review 055 (`adversarial`, three reviewers) found a one-actor fix (055-A) and a decision (055-B): no freeze candidate. Plan 032 fixed 055-A, D, E and accepted B, C; review 056 (`change`) found nothing. Open: 047-A (doconvoy). Clean since 055: 056. Review 057 (`adversarial`, three reviewers) found fixes the action rule requires: the server rolls an account back to retired keys (057-A, high), a two-context anchor race (057-B), an owner's hidden rotation (057-C): no freeze candidate. Plan 033 fixed 057-A to E; review 058 (`change`) found nothing to fix. Open: 047-A (doconvoy). Clean since 057: 058. Review 059 (`adversarial`, three reviewers) found fixes the action rule requires (059-A to D) and a decision (059-E): no freeze candidate. Plan 034 fixed 059-A to D and G, and accepted E and F; review 060 (`change`) found nothing. Open: 047-A (doconvoy). Clean since 059: 060. Review 061 (`adversarial`, three reviewers) found fixes the action rule requires (061-A, B, C, E) and a decision (061-D): no freeze candidate. Plan 035 fixed 061-A to F (D: catch up, the user's decision); review 062 (`change`) found nothing. Open: 047-A (doconvoy, now also `await` on `createInvite` and `inviteAnchor`). Clean since 061: 062. Review 063 (`adversarial`, three reviewers) found that hiding the new wrap too brings a thief's re-wrapped keys back after `secureAccount` (063-A, high, a decision) and a draft sealing twice (063-B): no freeze candidate. Plan 036 fixed 063-A to C (A: a proof for `reconcile`'s own approvals, the user's decision); review 064 (`change`) found nothing. Open: 047-A (doconvoy). Review 065 (`adversarial`, three reviewers) found that a proven re-key copied while pending comes back after `secureAccount` when the server hides the new keys (065-A, high, a decision) and a streamed part encrypted under a zero key after `discard()` (065-B): no freeze candidate. Plan 037 fixed 065-A to D (A: `secureAccount` re-wraps no pending re-key, the user's decision); review 066 (`change`) found nothing. Open: 047-A (doconvoy). Review 067 (`adversarial`, three reviewers) found plan 037's re-wrap limit steerable both ways (067-A, a decision) and a write sealed under a zero key when `close()` or a reload lands mid-write (067-B, high): no freeze candidate. Plan 038 reverted plan 037's limit (065-A accepted, the user's decision) and fixed 067-B and C; review 068 (`change`) found nothing. Open: 047-A (doconvoy). Review 069 (`adversarial`, three reviewers) found the account key wiped by `lock()` while a vault call uses it (069-A, high) and a part stream decrypting under a wiped key (069-B): no freeze candidate. Plan 039 fixed 069-A to C; review 070 (`change`) found nothing. Open: 047-A (doconvoy). Clean since 069: 070. Plan 040 (hardening, no finding: refuse zeroed keys where they would be used, an await-interleaving harness) went to review 071 (`design`, one fresh-context reviewer): the draft's decrypt-side guard was swallowed as "absent" (071-A) and made regression tests vacuous (071-B); plan revised; no protocol fix, and 071-E (`lock()` during an unlock) is availability. Plan 040 executed: 071-A to C, E fixed. Review 072 (`change`, plan 040): a zeroed local device key fails every unlock instead of re-registering (072-A, availability), text (B), an accepted residual (C); nothing the action rule counts. 072-A and B fixed, C documented in `using.md`. Review 073 (`adversarial`, three fresh-context reviewers: roots, races between devices, parsers) found fixes the action rule requires: a buffered `part()` after `close()` decrypting under the wiped key (073-A, one actor) and a stored rotation reported failed leaving no team re-keyed (073-B, A2 alone); a decision on rotations undoing other devices' writes at the old version (073-C); a combined attack resting on a wrong premise (073-D): no freeze candidate. Open: 047-A (doconvoy), 073-A to G. Clean since 069: none (073 resets the count). Review 074 (`design`, plan 041, one fresh-context reviewer): the draft's restart spent a second PIN evaluation (074-A) and missed `secureAccount`'s first reads (B); revised: credentials compared from the start, member wraps listed once, last; 073-E's root dropped and accepted with 073-D (074-E). No protocol fix. Clean since 073: 074. Plan 041 executed: 073-A to C, F, G fixed; D, E accepted. Open: 047-A (doconvoy). Review 075 (`change`, plan 041): text (075-A, B), an availability acceptance (C), a key wipe (D); nothing the action rule counts. 075-A, B, D fixed, C accepted. Review 076 (`adversarial`, three fresh-context reviewers: account side, a team's life, contexts and content) found no one-actor attack; two combined attacks with small fixes (076-A, a failed seal's draft reused under another id, resting on review 065 D's wrong premise; 076-B, a stored team rotation ending in an error leaves the session at n), text (C), availability (D, E). The user decided (2026-11-28) to read the action rule by its letter: two-actor findings with small fixes don't reset the count (stop rule above). **Freeze candidate since reviews 075 (`change`) and 076 (`adversarial`)**, the first adversarial round with no one-actor attack. Open: 047-A (doconvoy), 076-A to E (small fixes and text, done before the first release; they don't count). Review 077 (`design`, plan 042, one fresh-context reviewer) rewrote the draft rule (077-A), replaced the stale flag with a write floor (B), and narrowed the second look (C), the wipes (D) and the vault's adoption (E); no protocol fix. Plan 042 executed: 076-A to E fixed (E6 accepted). Review 078 (`change`, plan 042): a robustness line (078-A, unconfirmed) and text (B); nothing the action rule counts. 078-A and B fixed. A benchmark (2026-11-28) showed owner overviews, a lagging floor and old items fetching the whole chain (8.3 MB at 50 members × 500 versions), again after each rotation; the user decided on library fixes and documented v1 limits (plan 043), the record format kept for v2. Review 079 (`design`, plan 043, one fresh-context reviewer): `toVersion` against the kit's store (079-A), the rotation's listing (B), the stale session floor (D), the device cache deferred (E); no protocol fix. Plan 043 executed (overview after a rotation 763 KiB → 4 KiB at 10 × 200; a rotation 4 store calls whatever the team's size; one history read per session, stated in `scope.md`). Review 080 (`change`, plan 043): one text fix (080-A, done); nothing the action rule counts. Review 081 (`change`, the models): every model and mutation passes again (2026-11-28); D-68's invite proof (081-A) and owners' own re-keys (081-B) aren't modelled; no protocol finding. Plan 044 executed: `invite.spthy` and `own-rekey.spthy`, every lemma as expected, every mutation caught (six models, about 7.5 minutes); freshness (042 D) stated, not proven. Review 082 (`change`, plan 044): the bound-invite lemma restates its restriction (082-A, a stronger lemma verified), the vault half of D-47 assumed (B), text (C, D); nothing the action rule counts. 082-A to C fixed. Review 083 (`change`, `cc1` and `stream.ts` line by line): a capitalised phrase refused at recovery (083-A, availability) and unwiped chunk copies (B), both fixed; nothing the action rule counts. Wycheproof and the Go vector cross-check deprioritised: a post-quantum `cc2` is planned (the user's decision, 2026-11-28). 047-A closed (doconvoy plan 129, checked 2026-11-28). Open: none. Review 084 (`design`, plan 045, one fresh-context reviewer: `takeLinkKey({ keep: true })`): the reviewer rated it costly (a lasting page duty); the user accepted 084-B to F (2026-11-30), A fixed; no format change, so the count is unchanged. doconvoy plan 131 (`697167ea`) vendors `1955a30`: its Go key store refused `toVersion` (strict decoding), now honoured in both stores; the other integration duties already held. **Release before an audit** (the user's decision, 2026-11-29): 1.0.0 is published with no independent audit, stated at the top of the README and in SECURITY.md, and the vectors freeze with it (§13). The external audit stays open and welcome, not a gate: the README guides independent reviewers, starting from the [audit brief](audit-brief.md). After 1.0.0, every protocol change is a new version, readers first (AGENTS.md rule 2). Its brief, kept up to date by every review, is [audit-brief.md](audit-brief.md). Review 085 (`design`, D-70 `unlockWithPhrase` for doconvoy's offline export reader, one fresh-context reviewer): two combined-actor risks accepted (085-A, B), text fixed (C to F); a new method, no format change, so the count is unchanged. Review 086 (`change`, its code): text and a test (086-A, B), both done; nothing the action rule counts. Open: none. Review 087 (`design` and `complexity`, plan 046, `warnings()` reading each record once, one fresh-context reviewer): no actor gains anything; three low findings accepted (087-A, B, D), a text, a test and two simplifications done; no protocol change, so the count is unchanged. Reviews 089 (`design`, one fresh-context reviewer) and 090 (`change`) covered D-71, per-share keys (plan 048), a product feature the user approved as an exception to the action rule. Review 092 (`adversarial`, link shares only, one fresh-context reviewer): no one-actor attack; one combined attack closed before the format's first release (092-B), a small fix by the user's decision, so the count is unchanged. Review 093 (`change`) of it: one text (093-A), done. Review 091 (`change`, its writer `shareItem`): a wipe and two texts (091-A to C), done; nothing the action rule counts. Open: none. Reviews 088 (`design`, one fresh-context reviewer) and 094 (`change`) covered the post-quantum draft (D-72, plan 047), kept on its own branch: no released format changes, and it needs its own two clean reviews before its freeze. Review 095 (`adversarial`, its code and spec, two fresh-context reviewers): no one-actor attack on content or keys; a stolen owner key could block honest rotations (095-A, availability, a small fix), two risks accepted (095-B to D), the rest fixed. For the draft: 1 of 2. Open: none.

## Findings

| Id | Kind | Severity | Status | Resolved by |
| --- | --- | --- | --- | --- |
| 001-A | Missing threat | High | Fixed | D-41, SP-25, TH-45 (plan 008) |
| 001-B | Unspecified | High | Fixed | D-42, SP-26 (plan 008) |
| 001-C | Overclaim | Medium | Fixed | D-44, `team.memberChanges` (plan 008) |
| 001-D | Wrong claim | Medium | Fixed | D-43, TH-47 (plan 008) |
| 001-E | Wrong claim | Low | Fixed | TH-44 actor (edit) |
| 001-F | Overclaim | Low | Fixed | SP-10 Limits (edit) |
| 001-G | Missing threat | Medium | Fixed | D-42, TH-46 (plan 008) |
| 002-A | Spec → code | Medium | Fixed | D-43 writer rules, §11 (plan 008 C) |
| 003-A | Overclaim | High | Fixed | D-48 (plan 009) |
| 003-B | Wrong claim | High | Fixed | D-45 |
| 003-C | Overclaim | Medium | Fixed | D-46 |
| 003-D | Overclaim | Medium | Fixed | TH-47, SP-12 Limit, D-43 (edit) |
| 003-E | Wrong claim | Medium | Fixed | D-47 |
| 003-F | Missing threat | Medium | Fixed | TH-48 |
| 003-G | Overclaim | Low | Fixed | TH-14, D-31 (edit) |
| 003-H | Wrong claim | Low | Fixed | TH-36 (edit) |
| 003-I | Spec → code | Low | Fixed | `advanceAnchor` (plan 009) |
| 003-J | Spec → code | Low | Fixed | D-49 (plan 009) |
| 004-A | Hardening | Low | Fixed | D-50 (plan 010) |
| 004-B | Hardening, simplification | Medium | Fixed | D-50 (plan 010) |
| 004-C | Combined attack | Medium | Accepted | TH-49 (integration duty) |
| 004-D | Overclaim | Low | Fixed | Guides (edit, plan 010) |
| 004-E | Spec → code | Low | Fixed | D-50 (plan 010) |
| 004-F | Spec → code | Low | Fixed | D-50 (plan 010) |
| 005-A | Forgeable input, combined attack | Medium | Fixed | D-51 (plan 011); incomplete, see 006-B, 006-C |
| 005-B | Stale text | Low | Fixed | Guides, §3.8 (edit, plan 011) |
| 005-C | Stale text | Low | Fixed | Course (maintain-course) |
| 006-A | Combined attack | Medium | Accepted | TH-50, SP-03 Limit |
| 006-B | Forgeable input, combined attack | High | Fixed | D-52 (plan 012) |
| 006-C | Forgeable input, wrong claim | High | Fixed | D-52 (plan 012) |
| 006-D | Overclaim | Low | Fixed | §7.3, TH-23 (edit, plan 012) |
| 006-E | Missing threat | Medium | Fixed | D-53, TH-51 (plan 013) |
| 007-A | Spec cost | High (cost) | Fixed | D-52 advance (plan 012) |
| 007-B | Forgeable input | Medium | Fixed | D-52, §5.11 (plan 012) |
| 007-C | Missing threat | Medium | Fixed | `state_conflict`, TH-46 (plan 012) |
| 007-D | Spec gap | Low | Fixed | D-52 (plan 012) |
| 007-E | Stale text | Low | Fixed | SP-07, §4.3, §5.7 (plan 012) |
| 007-F | Residual | Low | Accepted | SP-07 assumptions, TH-05 |
| 008-A | Forgeable input | High | Fixed | D-53 `writeKeyId` (plan 013) |
| 008-B | Hardening | Medium | Accepted | Scope rule 2, integration guide (plan 013) |
| 008-C | Spec gap | Medium | Fixed | Scope rule 2 (plan 013) |
| 008-D | Spec gap | Medium | Fixed | §5.1, §5.4 (plan 013) |
| 008-E | Spec choice | Low | Fixed | cc1 in place (plan 013) |
| 008-F | Missing threat | Low | Fixed | TH-51, AS-05 (plan 013) |
| 009-A | Forgeable input, spec → code | High | Fixed | Owner snapshot pins held keys (plan 014) |
| 009-B | Combined attack, wrong premise | High | Fixed | D-54 (plan 015) |
| 009-C | Combined attack | Medium | Accepted | SP-11, SP-19, TH-12 limits; D-54 mitigations (plan 015) |
| 009-D | Hardening | Low | Fixed | `pin-upgrade-failed` (plan 014) |
| 009-E | Missing threat | Low | Fixed | TH-50, integration guide (plan 014) |
| 009-F | Hardening | Low | Accepted | TH-46 |
| 010-A | Forgeable input | High | Fixed | D-54 (plan 015) |
| 010-B | Forgeable input | High | Fixed | D-54: re-key fails, reported (plan 015) |
| 010-C | Wrong claim, combined attack | Medium | Accepted | Limits corrected (plan 015) |
| 010-D | Forgeable input | Medium | Fixed | D-54 roots agree (plan 015) |
| 010-E | Forgeable input | Medium | Fixed | D-54 (plan 015) |
| 010-F | Forgeable input | Medium | Fixed | Export refuses (plan 015) |
| 010-G | Residual | Medium | Accepted | Owner's anchor repair (plan 015) |
| 010-H | Hardening | Low | Fixed | §5.5 (plan 015) |
| 011-A | Simplification | Low | Fixed | D-66: every bundle holds a floor (plan 026, via 039-A) |
| 011-B | Stale text | Low | Fixed | Forgeability rows (with review 012) |
| 011-C | Stale text, simplification | Low | Fixed | D-54 restates the rules; D-48, D-50, D-52 point to it (with review 012) |
| 012-A | Stale text | Low | Fixed | Scope interface table (edit, with review 015) |
| 012-B | Stale text | Low | Fixed | Integration sizing table (edit, with review 015) |
| 012-C | Spec → code | Low | Fixed | §5.11, with 013-G (edit) |
| 012-D | Spec → code | Low | Fixed | §5.8 step 3 (edit, with review 015) |
| 012-E | Stale text | Low | Fixed | Integration guide, OprfService (edit, with review 015) |
| 012-F | Stale text | Low | Fixed | §5.4 (edit, with review 015) |
| 013-A | Forgeable input, overclaim | High | Fixed | D-55 (plan 016) |
| 013-B | Forgeable input, combined attack | High | Fixed | D-56 (plan 016) |
| 013-C | Combined attack, missing threat | Medium | Accepted | TH-04, SP-07, §6.8, guides (hardening direction: integration duty) |
| 013-D | Overclaim, combined attack | Medium | Accepted | Claim corrected: TH-45, TH-10, SP-25, SP-26; hardening declined (hardening direction); integration guide |
| 013-E | Missing threat | Medium | Accepted | TH-39 (integration duty, edit) |
| 013-F | Spec → code, spec gap | Medium | Fixed | Scope rule 3, §11, §12; kit refuses public deletes (edit) |
| 013-G | Hardening | Low | Fixed | §5.11: the check draws on the `enroll` share (edit) |
| 014-A | Forgeable input | High | Fixed | D-55 duplicate refusal (plan 016) |
| 014-B | Hardening | Medium | Fixed | D-56 reports, never refuses (plan 016) |
| 014-C | Wrong claim | Medium | Accepted | TH-12 Limit, D-56 consequence (plan 016) |
| 014-D | Hardening | Low | Fixed | D-55 `TRUST_FAILURE` for another hash (plan 016) |
| 014-E | Hardening | Low | Fixed | D-56 typed key (plan 016) |
| 015-A | Simplification | Low | Fixed | Integration guide Duties table; the `delete` row follows scope rule 3 (edit) |
| 016-A | Overclaim, spec → code | High | Fixed | D-57 (plan 017) |
| 016-B | Missing threat, wrong claim | High | Fixed | D-58 (plan 017) |
| 016-C | Missing threat | Low | Fixed | D-58 (plan 017) |
| 016-D | Stale text | Low | Fixed | TH-20, integration guide (plan 017) |
| 016-E | Combined attack | Low | Accepted | §5.11 step 3, using guide (plan 017) |
| 017-A | Forgeable input | High | Fixed | D-58: rotation re-wraps what opens (plan 017) |
| 017-B | Forgeable input | Medium | Fixed | D-58 server rule; numbering from published records (plan 017) |
| 017-C | Spec gap | Medium | Fixed | D-58: teams with a wrap that opens (plan 017) |
| 017-D | Spec gap | Medium | Fixed | D-57: reports added on reload (plan 017) |
| 017-E | Simplification | Medium | Fixed | D-57: the lowest root (plan 017) |
| 017-F | Spec gap | Medium | Fixed | D-58 paths (plan 017) |
| 017-G | Spec gap | Low | Fixed | Kit batch rule; `listDevices` (plan 017) |
| 017-H | Hardening | Low | Accepted | D-58 consequence, TH-46 |
| 018-A | Stale text | Low | Fixed | §12, `session.ts` comments (edit) |
| 018-B | Stale text | Low | Fixed | §6.1 step 2 (edit) |
| 018-C | Spec → code | Low | Fixed | §11, scope rule 5 (edit) |
| 018-D | Spec → code | Low | Fixed | §4.2, D-58; residual recorded (edit) |
| 019-A | Forgeable input, wrong claim | High | Fixed | D-59 (plan 018) |
| 019-B | Missing threat | High | Fixed | D-60 (plan 018) |
| 019-C | Overclaim | Medium | Accepted | TH-04, AS-06 (plan 018; server-controlled history) |
| 019-D | Combined attack, wrong premise | Medium | Fixed | D-61 (plan 018) |
| 019-E | Stale text | Low | Fixed | §5.5, Duties, TH-05 (plan 018) |
| 020-1 | Forgeable input | Medium | Accepted | TH-04: a re-join on a device with no vault anchor is a first contact; Duty (plan 018) |
| 020-2 | Spec gap | Medium | Fixed | D-59: `rekey` with an owner's anchor and no bundle |
| 020-3 | Forgeable input | Low | Accepted | D-60 consequence: `teamIds` only adds reports |
| 020-4 | Missing path | Low | Accepted | D-60 consequence: warnings read the wraps |
| 020-5 | Hardening | Medium | Fixed | D-60: the proven repair |
| 020-6 | Forgeable input | High | Fixed | D-61: every setup needs a credential |
| 020-7 | Wrong claim | Low | Fixed | D-61; `recover` |
| 021-A | Stale text | Low | Fixed | Key hierarchy (edit) |
| 021-B | Stale text | Low | Fixed | §12, TH-04 index row (edit) |
| 021-C | Stale text | Low | Fixed | §9 (edit) |
| 021-D | Spec → code | Low | Fixed | `joinTeam` checks the held floor, with a test |
| 022-A | Wrong premise | Medium | Accepted | TH-20, D-58, integration guide: support archives a planted wrap; kit `archive` (plan 019) |
| 022-B | Spec → code | Medium | Fixed | D-62 (plan 019) |
| 022-C | Overclaim | Medium | Accepted | TH-41 (plan 019) |
| 022-D | Overclaim | Low | Fixed | §5.11 (plan 019) |
| 023-A | Wrong premise | Low | Fixed | D-62 consequence |
| 023-B | Spec gap | Medium | Fixed | D-62: the revision kept |
| 023-C | Hardening | Medium | Fixed | D-62: roster-held writers only |
| 023-D | Simplification | — | Dropped | Rejected in D-62 |
| 023-E | Spec gap | Low | Fixed | §6.1 step 1, D-62 |
| 023-F | Spec gap | Low | Fixed | Clean-up; revision cap |
| 024-A | Overclaim, spec → code | Medium (025-A) | Fixed | D-62 amended (plan 020) |
| 024-B | Spec → code | Low | Fixed | Scope rule 4, §11 (plan 020) |
| 024-C | Stale text | Low | Fixed | `team-state.ts` comment, course (plan 020); ledger residual narrowed |
| 025-A | Overclaim, spec → code | Medium | Fixed | D-62 amended (plan 020) |
| 025-B | Wrong premise | Medium | Fixed | D-63: with a floor, `team-state` counts only under the newest keys (plan 020) |
| 025-C | Overclaim, missing threat | Medium | Accepted | TH-25, SP-18 Limit, integration guide (plan 020) |
| 025-D | Overclaim | Low | Fixed | TH-20, §5.11 (plan 020) |
| 025-E | Spec → code | Low | Fixed | §6.1 step 7 (plan 020) |
| 026-A | Simplification | Medium | Fixed | D-63 (plan 020) |
| 026-B | Forgeable input, spec gap | Medium | Fixed | D-62 amended: an unknown version is never replaced (plan 020) |
| 026-C | Spec gap | Low | Dropped | Moot: plan 020 has no write |
| 026-D | Hardening | Low | Dropped | Moot: plan 020 has no write |
| 026-E | Spec gap | Low | Fixed | Scope rule 4: revision + 1, relied on (plan 020) |
| 026-F | Simplification | — | Fixed | D-66: `team-state` retired (plan 026, via 039-A) |
| 027-A | Hardening (test coverage) | Low | Fixed | Fuzz parser reads the revision (plan 021) |
| 028-A | Spec → code, overclaim | Medium | Fixed | D-58 amended: a team whose bundles fail stops only that team (plan 021) |
| 028-B | Missing threat | Low | Accepted | D-63 accepted risk (plan 021) |
| 028-C | Simplification | — | Fixed | D-66: `team-state` retired (plan 026, via 039-A) |
| 028-D | Stale text | Low | Fixed | `member-custody.ts` comment (plan 021) |
| 028-E | Overclaim | Low | Fixed | TH-20 (plan 021) |
| 029-A | Spec → code | Low | Fixed | `warnings()` (plan 022) |
| 030-A | Spec → code | Medium | Fixed | List before writing (plan 022) |
| 030-B | Spec → code | Low | Fixed | `createTeam`'s roster version; §6.3 (plan 022) |
| 030-C | Overclaim | Medium | Accepted | TH-37, TH-47, SP-12 Limit (plan 022) |
| 030-D | Spec → code | Low | Fixed | `advanceAnchor` conflict path (plan 022) |
| 030-E | Wrong claim | Low | Fixed | Using guide, `VaultWarning` (plan 022) |
| 030-F | Wrong claim | Low | Fixed | Using guide, `VaultWarning` (plan 022) |
| 030-G | Spec gap | Low | Fixed | Scope rule 3 (plan 022) |
| 031-A | Stale text | Low | Fixed | §12 (plan 023) |
| 032-A | Wrong claim, spec → code | Medium | Fixed | D-56 amended (plan 023) |
| 032-B | Missing threat | Medium | Fixed | D-64 (plan 023) |
| 032-C | Wrong claim | Medium | Fixed | D-65; SP-16 Limit (plan 023) |
| 032-D | Spec → code | Low | Fixed | `createTeam` (plan 023) |
| 032-E | Wrong claim | Low | Fixed | Owner refusals, §9 (plan 023) |
| 032-F | Missing threat | Low | Accepted | D-58, TH-28 (plan 023) |
| 032-G | Note | Low | Fixed | TH-25 (plan 023) |
| 033-1 to 7 | Design | — | Fixed | Taken in plan 023's spec (D-56 amended, D-64, D-65) |
| 034-A | Stale text | Low | Fixed | Scope, §5.9 (plan 024) |
| 034-B | Stale text | Low | Fixed | §6.7, §12, `owner.ts` comments (plan 024) |
| 035-A | Spec → code, wrong claim | Medium | Fixed | D-54 amended: the repair replaces the local anchor (plan 024) |
| 035-B | Spec → code | Medium | Fixed | D-58 amended: a wrap read by identity that doesn't parse costs only its method (plan 024) |
| 035-C | Wrong claim | Low | Fixed | Recovery warning action; `UNSUPPORTED_VERSION` (plan 024) |
| 035-D | Spec → code | Low | Fixed | §6.7, §12 (plan 024) |
| 035-E | Wrong premise | Low | Fixed | §4.1 (plan 024) |
| 036-A | Stale text | Low | Fixed | §5.4 (plan 025) |
| 036-B | Stale text | Low | Fixed | Using guide, `status()` (plan 025) |
| 037-A | Missing threat | Low | Accepted | TH-17 (owner compromise group) |
| 037-B | Spec → code, wrong claim | Low | Fixed | D-58 amended: the same-PIN check skips a PIN wrap whose `kdf` is refused (plan 025) |
| 037-C | Spec → code | Low | Fixed | D-58 amended, §4.1, §5.4: this device's wrap that doesn't open is unreadable (plan 025) |
| 037-D | Wrong claim | Medium | Accepted | TH-20, SP-07, D-54 consequence (plan 025) |
| 037-E | Wrong premise, combined attack | Medium | Accepted | TH-20, SP-07, D-54 consequence (plan 025) |
| 038-A | Wrong claim | Low | Fixed | §5.5, using guide: `listDevices()`'s `current` (edit after review 038) |
| 038-B | Stale text | Low | Fixed | SP-26 Verification (edit after review 038) |
| 039-A | Simplification | Low | Fixed | D-66 (plan 026) |
| 039-B | Simplification | — | Fixed | D-58's current rule (plan 026) |
| 040-A | Stale text | Low | Fixed | §3.8 step 3: an entry that doesn't decode (edit after review 040) |
| 040-B | Spec → code, wrong claim | Low | Fixed | §4.3, D-66: a ciphertext above the bound is `MALFORMED_RECORD` (edit after review 040) |
| 041-A | Wrong claim | Medium | Accepted | TH-20, SP-07, D-54 text: a script in the vault deletes the vault's anchor (edit after review 041) |
| 041-B | Wrong claim | Low | Fixed | D-54, integration guide: clear a receiving context's anchor after a repair (edit after review 041) |
| 041-C | Wrong claim | Low | Fixed | D-54: a forged vault anchor also fails opens and `leaveTeam` (edit after review 041) |
| 041-D | Missing threat | Low | Accepted | TH-46: a session replays an older wrap revision (edit after review 041) |
| 042-A | Model abstraction | Low | Fixed | `chain.spthy`: seal with the team alone, looser than §4.5 (edit after review 042) |
| 042-B | Model lemma | Low | Fixed | `chain.spthy`: the anchored join and no-fork lemmas compare the key held (edit after review 042) |
| 042-C | Overclaim | Low | Fixed | SP-07's formal line, README: rollback and roots not modelled (edit after review 042) |
| 042-D | Wrong claim | Low | Fixed | `recovery.spthy`, README: the version orders re-keys; freshness not modelled (edit after review 042) |
| 042-E | Stale text | Low | Fixed | README, model headers: readers in one slot, owner key replacement, the request's team (edit after review 042) |
| 043-A | Residual, revisit met | Medium | Fixed | TH-04, integration and using guides: the anchor code compared before approving; doconvoy's screen to build (edit after review 043) |
| 043-B | Residual group | Medium | Accepted | Direction guide: server-controlled history, 13 rows, the first v2 project (edit after review 043) |
| 043-C | Missing disclosure | Low | Fixed | `scope.md`: what a malicious server can still do (edit after review 043) |
| 043-D | Missing disclosure | Low | Fixed | Guides: replace inboxes after a removal, TH-30 (edit after review 043) |
| 043-E | Combined attack (availability) | Low | Accepted | TH-46: with the PIN budget spent, device or support only (edit after review 043) |
| 043-F | Simplification | — | Fixed | Direction guide: support-restore and session-theft groups (edit after review 043) |
| 044-A | Stale text | Low | Fixed | §5.11 step 2: a planted bundle with no floor no longer opens (D-66); cite §5.9 (edit after review 044) |
| 044-B | Stale text | Low | Fixed | Integration Duties: the anchor code as the alternative for invites the server sends (043 A) (edit after review 044) |
| 044-C | Simplification | — | Fixed | D-52 status and `using.md`: cite the current floor rule (D-54, §5.8) (edit after review 044) |
| 045-A | Combined attack | Medium | Accepted | D-67 Consequence, SP-14 Limit, TH-50, §7.4: a removed member with the server undoes a replacement for rebuilt inbox links (plan 028) |
| 045-B | Hardening | Low | Fixed | `openInboxKey` wipes the secret key on failure (plan 028) |
| 045-C | Simplification | — | Fixed | `inboxLinkKey` has no `ready` precondition (plan 028) |
| 045-D | Wrong claim | Low | Fixed | TH-50 actors name A6 (plan 028) |
| 045-E | Missing duty | Low | Fixed | Integration guide: a failed `inboxLinkKey` shows the error, no fallback to the server (plan 028) |
| 047-A | Forgeable input (integration) | Medium | Fixed | doconvoy: the `/_auth/establish` redirect can rewrite the anchor's fragment, and a join without a held anchor is silent. Fixed in doconvoy plan 129 (`3fbf6011`): the invite is held on the app origin and never enters a redirect (`#join` marker only); a join with no held invite is unproven, its pending screen shows the anchor code, and its approval requires it (`row.needsCode`). Library text: integration guide, §3.5, `scope.md` (plan 029) |
| 047-B | Residual (TH-04, owner side) | Medium | Fixed | D-68, SP-24 (plan 029): a join proven by an owner's invite; the server's keys read unproven |
| 047-C | Residual premise changed | Low | Fixed | D-32 superseded by D-68 (plan 029) |
| 047-D | Hardening | Medium | Fixed | Record-free invite proof adopted by the user (2026-11-16): D-68, SP-24, §3.5, §4.2, §6.4, §6.9 (plan 029) |
| 047-E | Overclaim | Medium | Fixed | Integration guide, TH-04, `scope.md`: the anchor code covers the team, not the keys (plan 029) |
| 047-F | Spec → code | Low | Fixed | §3.5 and `takeLinkKey`'s doc comment: keys only (plan 029) |
| 048-A | Forgeable input (detection) | Low | Accepted | §6.9: `invite-shared` counts a record that copies an invite key without a proof: a hint, not proof of reuse |
| 049-A | Wrong claim, forgeable input | High | Accepted | D-69, SP-03 Limit, TH-06, TH-31, `scope.md`, integration guide: the record keeps the key for server-built links and reminders (plan 030) |
| 049-B | Combined attack | Medium | Accepted | TH-03, TH-38, SP-05 Limit, §6.7, key hierarchy, D-13, SP-24, integration guide: new invite links after removing an owner (plan 030) |
| 049-C | Wrong claim | Low | Fixed | SP-24 Limit (plan 030) |
| 049-D | Overclaim | Low | Fixed | §3.4, SP-18 Limit, TH-23 (plan 030) |
| 049-E | Spec → code | Low | Fixed | Writers check ids; §1 (plan 030) |
| 049-F | Spec → code | Low | Fixed | List reads guarded (plan 030) |
| 049-G | Spec → code | Low | Fixed | The PIN upgrade written apart (plan 030) |
| 049-H | Spec → code | Low | Fixed | `status()` through the floor check; §12 (plan 030) |
| 049-I | Hardening | Low | Fixed | Wipes, `samePhrase`, `joinTeam` order (plan 030) |
| 049-J | Overclaim | Low | Fixed | §3.5, D-15, rule 10, integration guide (plan 030) |
| 051-A | Wrong claim | Medium | Fixed | Integration guide: `createInvite()` only for links the server never sees; a server-delivered link carries `inviteAnchor()` (edit after review 051) |
| 051-B | Simplification | — | Fixed | TH-03 and the key hierarchy cite SP-05's Limit and §6.7 (edit after review 051) |
| 051-C | Simplification | — | Fixed | §6.4 step 2 in ordered sub-steps (edit after review 051) |
| 052-A | Forgeable input, spec → code | High | Fixed | Every rotation and the overview (§6.5 step 3, plan 031) |
| 052-B | Wrong claim, missing threat | Medium | Fixed | Invites bound to an account: D-68 amended, `createInvite({ accountId })`, SP-24, TH-37, TH-43 (plan 031) |
| 052-C | Forgeable input | Medium | Fixed | Consecutive keys versions (§4.2, §5.9, plan 031) |
| 052-D | Spec → code, overclaim | Low | Fixed | Empty FINAL refused (§3.4); §5.1, §2 text; the Argon2id allocation error to the audit brief (plan 031) |
| 052-E | Overclaim | Low | Fixed | §6.9 and the integration guide (plan 031) |
| 052-F | Combined attack | Medium | Accepted | TH-38, integration guide, residual (plan 031) |
| 054-A | Stale text | — | Fixed | Ledger rows TH-37, TH-43 and the out-of-scope line after D-68, D-69 (review 054) |
| 054-B | Residual group | Medium | Accepted | Direction guide: server-controlled history at 15 rows (review 054) |
| 055-A | Forgeable input | Medium | Fixed | The transfer carries the verified tip (§3.8, plan 032) |
| 055-B | Wrong claim, combined attack | Medium | Accepted | TH-41, D-45, SP-23 Limit, TH-37, integration guide (plan 032, user's decision) |
| 055-C | Combined attack | Low | Accepted | TH-20, integration guide: leave unknown teams after `secureAccount` (plan 032) |
| 055-D | Missing duty | Low | Fixed | `rekey-needed` comment and the guide name `oldPhrase` (plan 032) |
| 055-E | Spec → code | Low | Fixed | `foreign-member-keys` from the consecutive history; §4.2 (plan 032) |
| 057-A | Spec → code | High | Fixed | A held version missing from the list, or a handle below it, is `key_mismatch` (§6.8, §6.9, plan 033) |
| 057-B | Forgeable input | Medium | Fixed | Local versions and anchors advance only, in one step across contexts (§3.7, §12, plan 033) |
| 057-C | Spec → code | Low | Fixed | A rotation's reload below the version written is `rollback` (§6.6 step 6, plan 033) |
| 057-D | Overclaim | Low | Fixed | §3.7 and key hierarchy (non-extractable), D-22, §3.5, `using.md` (history), integration guide (links opened by members), SP-18 Limit (submissions) |
| 057-E | Hardening | Low | Fixed | The account key is wiped when a registration write fails (plan 033) |
| 059-A | Spec → code | Medium | Fixed | A rotation's reload must find the record it built (§6.6 step 6, plan 034) |
| 059-B | Spec → code | Medium | Fixed | Writes and rotations catch up to the device's anchor (§6.6 step 1, §7.1, plan 034) |
| 059-C | Combined attack | Low | Fixed | `secureAccount` re-keys the teams the rotation re-wrapped (§5.11, plan 034) |
| 059-D | Forgeable input | Low | Fixed | Two wraps for one version fail that team before any write (§4.3, plan 034) |
| 059-E | Overclaim, combined attack | Low | Accepted | SP-24 Limit, TH-43: a rewriter with the seed moves the anchor (plan 034, user's decision) |
| 059-F | Forgeable input | Low | Accepted | TH-44, D-58, integration guide: a planted PIN wrap (plan 034) |
| 059-G | Missing threat, overclaim | Low | Fixed | §5.11, TH-37, `add-algorithm-suite`, audit brief (plan 034) |
| 061-A | Combined attack, wrong premise | Medium | Fixed | An owner's own keys approved only as the session's newest bundle (§6.5, §6.9, D-47, plan 035) |
| 061-B | Spec → code | Low–medium | Fixed | Keys below any version an account held in a roster down to version 1 are refused (§6.9, plan 035) |
| 061-C | Forgeable input | Low–medium | Fixed | `warnings()` keeps every warning when the recovery wrap is gone (§12, `using.md`, plan 035) |
| 061-D | Combined attack, wrong premise | Low–medium | Fixed | `createInvite` and `inviteAnchor` are async and catch up first (§6.4, §12, D-68, plan 035, user's decision) |
| 061-E | Spec → code | Low | Fixed | `remove` refuses the caller's own id (§6.6 step 1, plan 035) |
| 061-F | Overclaim, missing threat | Low | Fixed | `using.md` row, ticket revival (TH-43, SP-24, key hierarchy), TH-38 one owner's devices, per-store catch-up (§6.6, §7.1), phrase replacement's hidden team (§5.10, integration guide), TH-04 owner authority (plan 035) |
| 063-A | Combined attack, wrong premise | High | Fixed | `reconcile` approves an owner's own re-key only when held and proven (§6.9, D-47, plan 036, user's decision) |
| 063-B | Spec → code | Medium–low | Fixed | A draft is closed while it seals (§7.1 step 4, plan 036) |
| 063-C | Missing threat, overclaim | Low | Fixed | TH-04 (re-join after leaving), integration guide (planted recovery wrap), `using.md` (reads pending at `close()`) (plan 036) |
| 065-A | Combined attack, wrong premise | High | Accepted | Plan 037's re-wrap limit reverted after review 067 A (plan 038, user's decision): accepted with its premise corrected (D-47, SP-22 Limit, TH-12, TH-13) |
| 065-B | Spec → code | Medium | Fixed | A stream never starts once its draft is closed (plan 037) |
| 065-C | Spec → code | Low | Fixed | `leaveTeam` reads the bundles once (plan 037) |
| 065-D | Missing threat, overclaim | Low | Fixed | SP-06, TH-05, `using.md`, integration guide (plan 037) |
| 067-A | Spec → code, wrong premise | High | Fixed | Limit reverted (plan 038, user's decision); TH-28 names a held wrap withheld while an older opens |
| 067-B | Spec → code | High | Fixed | Each call gets its own copy of a team key, wiped after (plan 038) |
| 067-C | Stale text, overclaim | Low | Fixed | `using.md`, D-65 (plan 038) |
| 069-A | Spec → code | High | Fixed | Each vault call holds the account it took; `lock()` wipes it once no call does (plan 039) |
| 069-B | Spec → code | Medium–low | Fixed | A part stream copies its key before it waits for the source (plan 039) |
| 069-C | Spec → code, overclaim | Low | Fixed | A closed session throws; `leaveTeam` refuses with no wrap; unknown-version wraps accepted (D-58, TH-46); text (plan 039) |
| 047-G | Stale text | Low | Fixed | §6.4 key-holder check and re-join pointer, D-59 Consequence, `scope.md`, §12 typo (plan 029) |
| 071-A | Overclaim (plan 040) | Medium | Fixed | Decrypt-side guard dropped; callers that read a failure as absent assert their key (plan 040, revised) |
| 071-B | Test guard (plan 040) | Medium | Fixed | No decrypt guard; zero checks and forging through raw libsodium (plan 040, revised) |
| 071-C | Overclaim (plan 040) | Low | Fixed | Writers of plaintext secrets assert them; `sign` checks the seed half (plan 040, revised) |
| 071-D | Simplification (plan 040) | — | Fixed | Link-value checks dropped from plan 040 |
| 071-E | Spec → code | Low | Fixed | An unlock opens only if no `lock()` ran since it began (plan 040, revised) |
| 071-F | Wrong claim (plan 040) | Low | Fixed | The invariant throws a plain `Error`; §9 unchanged (plan 040, revised) |
| 072-A | Spec → code (D-58) | Low | Fixed | A zeroed local device key is no registration again: `openDeviceWrap` back to its form before plan 040; a rotation skips it (`rotation.ts`); tests in `wiped-keys.test.ts` (after review 072) |
| 072-B | Stale text | Low | Fixed | `using.md`, §12: an unlock or `setup()` still running (after review 072) |
| 072-C | Missing threat | Low | Accepted | A zero secret from a key holder surfaces as the wiped-key error; residual; `using.md` (after review 072) |
| 073-A | Spec → code | Low | Fixed | `part()` copies its key before its first await; the harness refuses a wiped key tried in any run (plan 041) |
| 073-B | Spec → code | Medium | Fixed | A `STORE_ERROR` switch is adopted when the version is the new one and its recovery wrap opens under the new key (§5.7 step 6, plan 041) |
| 073-C | Missing threat, overclaim | Medium | Fixed | The user's decision: rotations compare the credentials from the start and list the member wraps last (§5.7 step 5); the round trip and the A2-timed window accepted: SP-09, SP-26 Limits, integration guide (plan 041, reviews 073, 074) |
| 073-D | Combined attack, wrong premise | Medium | Accepted | TH-38 attack text, the 049-B and 073-D residual rows, integration guide (plan 041) |
| 073-E | Spec → code | Medium–low | Accepted | Accepted with 073-D (review 074 E): TH-38, integration guide (plan 041) |
| 073-F | Wrong premise | Low | Fixed | TH-38, integration guide: links only from current owners (plan 041) |
| 073-G | Spec → code, overclaim | Low | Fixed | `checkId` at the fetch choke points (1); JSON indexing in the integration guide (2); the repair comment (3); 4, 5 accepted (plan 041) |
| 074-A | Wrong claim (plan 041) | Medium | Fixed | No restart: one PIN evaluation; credentials compared, member wraps listed last (plan 041, revised) |
| 074-B | Wrong claim (plan 041) | Low–medium | Fixed | The credential snapshot from the start of the vault method (plan 041, revised) |
| 074-C | Forgeable input (plan 041) | Low | Fixed | Device wraps never compared (plan 041, revised) |
| 074-D | Forgeable input (plan 041) | Low | Fixed | One listing, used by the build (plan 041, revised) |
| 074-E | Hardening with a cost (plan 041) | Low–medium | Fixed | 073-E's root dropped; accepted with 073-D (plan 041, revised) |
| 074-F | Spec → code (plan 041) | Low | Fixed | `checkId` at the fetch choke points (plan 041, revised) |
| 075-A | Stale text | Low | Fixed | §9's `STALE_VERSION` row (after review 075) |
| 075-B | Stale text | Low | Fixed | `scope.md`: "Undo a change made during a rotation" (after review 075) |
| 075-C | Spec → code (availability), overclaim | Low | Accepted | Availability, retry succeeds; `using.md`, §5.7 step 5 say "changed or upgraded" (after review 075) |
| 075-D | Hardening | Low | Fixed | `rotateAccount` wipes the new key before rethrowing (after review 075) |
| 076-A | Combined attack, wrong premise | Medium | Fixed | A seal that reached the store binds the draft to its id (§7.1 step 4, plan 042) |
| 076-B | Combined attack, overclaim | Medium | Fixed | A write floor in memory from `#rotate` (§6.6 step 6, SP-07 Limit, plan 042) |
| 076-C | Overclaim, missing duty | Medium | Fixed | Integration guide, `using.md`: lock, unlock and run `secureAccount` again (plan 042) |
| 076-D | Spec → code (availability) | Low | Fixed | The vault's version only goes up, in `#open` and `#replace` (plan 042) |
| 076-E | Availability, hardening, stale text | Low | Fixed | Text (1, 2, 3); `#teamKey` read retry and `#chainFrom` guard (4); export and receiver wipes, `close()` documented (5); 6 accepted (plan 042) |
| 077-A | Forgeable input (plan 042) | High | Fixed | The draft bound to its first stored seal's id, whatever came back (plan 042, revised) |
| 077-B | Wrong claim (plan 042) | High | Fixed | A write floor in memory instead of the stale flag (plan 042, revised) |
| 077-C | Spec → code (plan 042) | Medium | Fixed | The second look for reads only (plan 042, revised) |
| 077-D | Spec → code (plan 042) | Medium | Fixed | Wipes narrowed to buffers the call owns; `close()` keeps member keys, documented (plan 042, revised) |
| 077-E | Spec → code (plan 042) | Low | Fixed | One monotonic version rule in `#open` and `#replace` (plan 042, revised) |
| 078-A | Spec → code (robustness) | Low | Fixed | `#holdersOf` reads the chain `#chainFrom` returned; `#record` deleted (after review 078) |
| 078-B | Stale text | Low | Fixed | §9's `STALE_VERSION` row (after review 078) |
| 079-A | Spec → code (plan 043) | High | Fixed | `toVersion` inclusive, honoured by the kit, stated in the guide; both ends filtered (plan 043, revised) |
| 079-B | Forgeable input (plan 043) | High | Fixed | The rotation's listing fetched inside `#rotate` after the catch-up (plan 043, revised) |
| 079-C | Forgeable input (plan 043) | Medium | Dropped | The device cache deferred (079-E) |
| 079-D | Missing case (plan 043) | Medium | Fixed | The vault-context session takes the floor `maintainBundles` wrote (plan 043, revised) |
| 079-E | Hardening with a cost (plan 043) | Medium | Accepted | The device cache deferred to after the freeze; the first walk per session stated in the v1 limits (plan 043, revised) |
| 080-A | Stale text | Low | Fixed | `scope.md`: opening a team reads the versions since the account's floor (review 080) |
| 081-A | Missing coverage | Medium | Fixed | `formal/invite.spthy`: invite-proven keys come from the link, a bound invite proves only its account, TH-43 and TH-04 as traces, two mutations (plan 044) |
| 081-B | Missing coverage | Medium | Fixed | `formal/own-rekey.spthy`: an owner's own approval needs the vault's newest bundle and the phrase, 065 A as a trace, two mutations; freshness stated, not proven (plan 044) |
| 081-C | Missing coverage | Low | Accepted | Account rotation (§5.7) tested, not modelled; audit brief area 10 |
| 081-D | Stale text | Low | Fixed | `formal/README.md`: re-run dated, times, the transfer's floor, what isn't covered (review 081) |
| 082-A | Overclaim (model) | Low | Fixed | `binding_read_is_the_signed_one` added, broken by `MUT_BINDING_UNSIGNED` (the binding read from the record) and by `MUT_NO_TICKET_CHECK`; the bound-invite lemma described as its restriction restated (review 082) |
| 082-B | Overclaim (README) | Low | Fixed | `own-rekey.spthy` derives the proof's necessity; the newest-bundle check is a restriction, tested in `secure-account.test.ts` (review 082) |
| 082-C | Stale text | Low | Fixed | `Copy_bundle` is a marker: proofs are published when made (review 082) |
| 082-D | Stale text | Low | Fixed | Audit brief areas 5 and 9 name the new models (review 082) |
| 083-A | Spec → code | Low | Fixed | `recoverySeed` folds case as the confirmation does; §5.2 step 1 says so; the unit test capitalises (review 083) |
| 083-B | Hardening | — | Fixed | `streamEncryptChunks` wipes each plaintext chunk copy once encrypted (review 083) |
| 084-A | Spec gap | Low | Fixed | `takeLinkKey({ keep: true })` still removes an invalid value (plan 045) |
| 084-B | Missing threat | Medium | Accepted | A kept key is readable by the page's scripts while it is open; checklist: never log or send the address (plan 045, the user's decision) |
| 084-C | Missing threat | Medium | Accepted | A kept key is on screen and in session restore (TH-23, plan 045) |
| 084-D | Missing threat | Medium | Accepted | A copied page address carries a kept key (TH-23, SP-01 Limit, plan 045) |
| 084-E | Hardening | Low–medium | Accepted | Per-page choice; D-22 states inbox versus share exposure (plan 045) |
| 084-F | Product | Low | Accepted | One-time links: a reload spends a view or is refused, server-side (plan 045) |
| 085-A | Missing threat | Medium | Accepted | Offline records have no write-once store: a submission can be replaced under its id; attribution is the integration's (D-70) |
| 085-B | Missing threat | Medium | Accepted | Records handed out open with the phrase of their time; delete them after replacing a leaked phrase (D-70) |
| 085-C | Overclaim | Low | Fixed | SP-07 claim for a reader with fresh local stores replaced by the SP-19 Limit, team chain included (D-70) |
| 085-D | Spec gap | Low | Fixed | Persisted local stores refuse an older export (D-70) |
| 085-E | Product | Low | Fixed | Online-only warnings need not be shown offline (D-70) |
| 085-F | Simplification | — | Fixed | One phrase path in §5.4; no `commit` duty |
| 086-A | Overclaim | Low | Fixed | `unlockWithPhrase`: "nothing written to the record store"; the local stores advance (D-70) |
| 086-B | Spec → code | Low | Fixed | A store refusing the vault's upkeep write: tested with a member whose floor is behind |
| 087-A | Hardening | Low | Accepted | Foreign keys seen first, then the team's wraps gone from the second listing: not reported by that call; D-60, SP-12 Limit |
| 087-B | Wrong claim | Low | Accepted | `warnings()` takes published keys from the list, so a garbled `get` alone goes unnoticed there; the operations that use it refuse it (plan 046) |
| 087-C | Overclaim | Low | Fixed | SP-12 Verification: a team with none of its wraps served isn't reported (D-60) |
| 087-D | Residual | Low | Accepted | A credential changed on another device during `warnings()` can show one stale warning until the next call, never `foreign-member-keys` |
| 087-E | Test gap | — | Fixed | A different record listed at a held version (plan 046) |
| 087-F | Simplification | — | Fixed | `teamKeyStates` judges each team once |
| 087-G | Simplification | — | Fixed | `namesVersion` beside `rawField` |
| 088-A | Overclaim | High | Fixed | Plan 047 (proposal): the post-quantum goal depends on PIN wraps encrypted at rest; wraps copied earlier need `secureAccount` |
| 088-B | Missing threat | High | Fixed | Plan 047 (proposal): `member-kem` created only with, or after, its `member-keys` record |
| 088-C | Missing threat | High | Fixed | Plan 047 (proposal): keys with no valid `member-kem` drop their approval, never the rotation |
| 088-D | Overclaim | Medium | Accepted | A server can delay a team's switch to `cc1-xwing`, or cut the chain below it for a client with no later anchor; TH-32 to say so with plan 047 |
| 088-E | Overclaim | Medium | Fixed | Plan 047 (proposal): `cc1` inboxes stay exposed until replaced |
| 088-F | Spec gap | Medium | Fixed | Plan 047 (proposal): `member-kem` published in every `cc1-xwing` team |
| 088-G | Spec gap | Medium | Fixed | Plan 047 (proposal): new teams start in `cc1-xwing` with the setting on |
| 088-H | Missing threat | Low | Accepted | A recorded transfer opens to a quantum computer: its channel stays on the device; to document with plan 047 |
| 088-I | Spec gap | Low | Fixed | Plan 047 (proposal): documented limit of 200 members in `cc1-xwing` |
| 088-J | Spec gap | Medium | Fixed | Plan 047 (proposal): which record's suite each seal and hash uses |
| 088-K | Hardening | Low | Fixed | Plan 047 (proposal): a `"3"` link value has its own type |
| 088-L | Spec gap | — | Dropped | `chain_conflict` already covers a chain that breaks a rule |
| 088-M | Missing threat | Low | Fixed | Plan 047 (proposal): the vault compares the published X-Wing key with its own |
| 088-N | Hardening | — | Dropped | X-Wing binds the recipient's key; no attack |
| 089-A | Simplification | — | Fixed | Plan 048 (proposal): the share secret is derived from the team key, not stored |
| 089-B | Simplification | — | Fixed | Plan 048 (proposal): the share record is stored by the integration, not in the key store |
| 089-C | Overclaim | Medium | Fixed | Plan 048 (proposal): a destroyed share stops its link alone, not someone who opened it |
| 089-D | Missing threat | Medium | Fixed | Plan 048 (proposal): outsiders get an item only through an active link, older ones included |
| 089-E | Overclaim | Low | Fixed | Plan 048 (proposal): the comparison with the item record is gone; the rest is TH-50 |
| 089-F | Forgeable input | Low | Fixed | Plan 048 (proposal): the route chooses the call, not the link prefix |
| 089-G | Spec gap | Low | Fixed | Plan 048 (proposal): a lost reply: `shareItem` writes nothing and can be repeated |
| 089-H | Hardening | Low | Accepted | Plan 048 (proposal): a reused `shareId` revives its old link: a duty of the integration (§4.12, SP-27 Limit) |
| 089-I | Overclaim | Low | Fixed | Plan 048 (proposal): shares don't separate recipients from each other (TH-23) |
| 089-J | Spec gap | Low | Fixed | Plan 048 (proposal): a table of link prefixes; `"2"` is a share secret |
| 090-A | Overclaim | Low | Fixed | `key-hierarchy.md`, who can open what (edit) |
| 090-B | Stale text | — | Fixed | `security-properties.md`: *deferred*, SP-18 Limit (edit) |
| 090-C | Spec → code | — | Fixed | `labels.ts` (plan 048 step 3) |
| 090-D | Hardening | — | Fixed | The derivation refuses a wiped team key; `shareItem` holds its own copy (plan 048 steps 3, 4) |
| 091-A | Hardening | — | Fixed | `shareItem` wipes the item key if the derivation throws |
| 091-B | Stale text | — | Fixed | `scope.md`, `using.md`: `takeLinkKey({ kind: "share" })` (edit) |
| 091-C | Spec gap | Low | Fixed | `integration.md`: when to show a link, no record for a revoked share (edit) |
| 092-A | Spec gap | — | Fixed | `shareItem` derives the secret with the item's suite (§4.12) |
| 092-B | Combined attack | Medium | Fixed | The `share` record binds the item's manifest (§4.12, D-71 amended; user's decision) |
| 092-C | Spec gap | Low | Fixed | `integration.md`: who gets the `share` record, no caching, the server refuses one for a revoked share (edit) |
| 092-D | Spec → code | Low | Fixed | §4.12 states the wrapped key's upper bound (edit) |
| 092-E | Stale text | — | Fixed | `using.md` (`takeLinkKey` called twice), `shareItem`'s listed errors (edit) |
| 092-F | Hardening | — | Fixed | A test for the wipe of a wrapped key of the wrong length |
| 092-G | Hardening | Low | Fixed | `share.v1.json`: refused envelopes and link encodings |
| 093-A | Overclaim | Low | Fixed | §7.3, TH-23, D-71: a streamed read of forged parts fails only at its end (edit) |
| 094-A | Hardening | — | Fixed | Plan 047 (draft): the X-Wing key derivation refuses a wiped seed |
| 094-B | Spec gap | — | Fixed | Plan 047 (draft): `postQuantum` in a split layout |
| 094-C | Spec gap | — | Fixed | Plan 047 (draft): three errors the plan left open |
| 095-A | Hardening | Low | Fixed | Plan 047 (draft): a switched team's held keys get their `member-kem` too (§15.2) |
| 095-B | Overclaim | Medium | Accepted | SP-28 Limit: a `cc1` write refused at the switch opens the item stored after it |
| 095-C | Missing threat | Low | Accepted | TH-13: a thief's `member-kem` for copied keys |
| 095-D | Overclaim | Low | Accepted | SP-28 Limit, §15.2: a session thief delays the switch |
| 095-E | Spec → code | Low | Fixed | `reconcile` reports an approval dropped in the race |
| 095-F | Spec → code | Low | Fixed | `approve` with hidden held keys is `TRUST_FAILURE` |
| 095-G | Spec gap | Low | Fixed | §15.3: a switched team can't outgrow the record limit (edit) |
| 095-H | Hardening | — | Fixed | Tests for the rules whose removal went unnoticed |
| 095-I | Hardening | — | Fixed | A wiped key is no longer hidden as a store failure |

## Residuals

Accepted or partly mitigated risks, from the threat model's dispositions and the plans' notes. "Revisit" says what would make the reason stop holding; the `residuals` mode checks it.

| Threat | Actor | Residual | Why accepted | Revisit |
| --- | --- | --- | --- | --- |
| TH-04 | A2 | An unproven join (no invite, or a link the server delivered or redirected) trusts the chain served, and the owner trusts the keys shown; the anchor code covers the chain only | Fingerprints deferred (D-11); a proven join (D-68) closes both sides | D-11. A product delivers invites through its server (043 A; doconvoy moved to owner-shared links, 047) |
| TH-43 | A2, A11, A1, A4, A5 | Whoever holds an unbound invite link (an earlier invitee and a removed member included) makes a proven join until its issuer re-keys or leaves, and again if that owner is named again with the same keys (061 F); `invite-shared` is a hint a server can hide or trigger (048 A). Bound invites prove for their account alone (052 B). With the seed, the server also moves the anchor beside an unchanged ticket: the invitee joins a forged team, read as proven (059 E) | The link is the capability, approval stays human (D-68); binding needs the account to exist; signing the anchor would close one of two uses of a leaked seed (user's decision, plan 034) | A product that needs joins admitted without an owner, or can't bind invites |
| TH-44 | A11 | A session plants a well-formed PIN wrap where the version has none: the status reads the PIN set up and PIN unlocks fail (059 F) | Telling it from a real one costs an evaluation; `changePin` with the phrase replaces it (D-58) | A session able to do more with it |
| TH-05 | A2 | A device can't see newer state the server withholds, between its floor and that state | A server controlling delivery can always delay news | Key transparency (TH-38) |
| TH-09 | A2 | The OPRF key holder can brute-force a PIN | The server holds its OPRF key by design (AS-05) | A threshold OPRF |
| TH-11 | A8 | A PIN or phrase thief with a session can take over until support restores | Credentials are the account's proof | Restore authentication changes (TH-48) |
| TH-12, TH-13 | A7, A9 | Access copied before `secureAccount` and the re-key approvals | Past access can't be revoked (AS-07) | — |
| TH-14 | A4 with A2 | A server listing a removed member as active keeps them in, with no report | The active list is the integration's (D-31) | An owner-signed membership list |
| TH-15 | A5 | Any member can claim any author | Author signatures deferred (D-09) | D-09 |
| TH-17 | A6 | One stolen owner key is enough for a takeover; detection only | Owners are equals (D-06) | Multi-owner approval |
| TH-18 | — | A single-owner team freezes if the owner loses every credential | No server-side recovery (SP-19) | — |
| TH-20 | A9 | Injected script in the vault opens every bundle until detected | Isolating the vault is the integration's; the remedy is `secureAccount` | — |
| TH-21, TH-23 | A2, A10 | Links the server delivers or rewrites expose their key | An anonymous recipient can't authenticate the server | Signed inbox keys (D-20) |
| TH-23 | A9, A10, the user | A page that keeps the key in its address (`keep`, D-22) leaves it to the page's scripts, the screen, session restore and any copied address while it is open (review 084 B–D) | Link pages must survive a reload (the user's decision, 2026-11-30); the default still removes it | Per-share keys (D-22 Rejected) |
| TH-30 | A4 with A1 | A removed member opens new submissions to an old inbox | Inbox keys live as long as their link (D-20) | D-20 |
| TH-32 | A1, A2 | Recorded ciphertexts and a future quantum computer | No post-quantum suite in v1 | A hybrid suite |
| TH-36 | A1 | Archived wraps in a data theft still open with the old PIN and a server evaluation, or the old phrase | The archive makes restores possible (D-39) | Restore window length |
| TH-37 | A11 | An owner approving an unproven request without the out-of-band check; a first join proven by an unbound invite the thief obtained from an earlier invitee | Needs a human (AS-06); bound invites close the second (D-68, review 052 B) | Owner fingerprints (D-11) |
| TH-03, TH-38 | A4 (an owner removed since) with A2 | A client whose roots are all below an owner's removal (a joiner with an invite made before it, a device served an older floor) is shown a fork the removed owner signs, `ready`, with a key the removed owner holds (review 049 B) | Telling the fork apart needs a root above the removal; server-controlled history | Key transparency, owner fingerprints (D-11) |
| TH-31 | A2 | The server seals a submission to any inbox from the `inbox` record's public key, under any id, a genuine one replaced where the content store allows it (review 049 A) | The record keeps the key so a server can send links and reminders (D-69); a server that sends the link holds it anyway (TH-21) | A product whose server never needs inbox keys |
| TH-38 | A2 | Two honest owners, or one owner's two devices or contexts (061 F), writing the next version from the same chain: the server undoes one's removal for every client not rooted at it (review 052 F) | Telling the branches apart needs key transparency; the remover's devices see `chain_conflict` | Key transparency |
| TH-38 | A6 with A2 | Two records for one version, shown to different members | Needs key transparency | Key transparency |
| TH-41 | A8 | A phrase thief proves re-keys and races the member, until an owner removes the account or approves one set by hand; a thief whose re-key is approved first installs its own recovery key there, and `secureAccount` with a new phrase doesn't end it (review 055 B) | The phrase is the proof (D-33); refusing automatic approval of a recovery-key change would make every phrase replacement need owners (user's decision, plan 032) | A product that needs phrase replacement without owners, or a leak seen in practice |
| TH-46 | A11 | Garbage or deleted wraps make a team unavailable until support acts (`team-state` retired by D-66) | Availability, like TH-28 | — |
| TH-47 | A11 | Bait keys keep a member's keys unapprovable while the thief keeps the session | Only the newest keys are approved | — |
| TH-48 | A8, A7, A2 | A support restore brings back what an attacker can open | Restores are the integration's to authenticate | — |
| TH-49 | A2, A9 | A forged transfer opens a forged team in a receiving context | The two contexts share no secret; the channel is the integration's (D-29) | A shared secret between contexts |
| TH-50 | A4 or A5 with A2 | A holder of an older team key version and the server rewrite or add items | Readers can't order writes; the server's write-once rule is the barrier | D-09 with key transparency or an owner-signed item index |
| TH-12, SP-19 | A2 or a support restore, with the old account key | A retired account key version, served to a stateless or stale device or restored, opens with unchanged credentials; keys made there are the attacker's | No client rule tells a retired version from the current one without state (D-54) | Key transparency for account versions |
| TH-09, TH-51 | A2, A10 | One POPRF key per key id serves every account: a repeated proof nonce or one exported tweaked key reveals it; queries concentrate on it | Per-account public keys can't be pinned in client code (D-53) | Key ids rotated, or a cap per key id, in the integration |
| TH-20 | A9, A7 (account key), A2 | A planted floor on a device whose vault never verified the team, with a server serving a matching forged chain, is trusted until an owner's anchor is given | The vault has no other root there (D-54) | Owner fingerprints (D-11) |
| TH-12, SP-23 | A7 or A9 with the session, with A2 | Keys made without the phrase (`createTeam`, `joinTeam`, an unproven `rekey`) while the recovery wrap names the attacker's key carry it: its re-keys stay proven there, and a colluding server can publish them after `secureAccount`, until an owner approves the user's re-key by hand | No phrase-free source of the current recovery key that an account-key holder can't rewrite (D-56) | A locally pinned recovery key, or key transparency |
| TH-39 | A2 or A3 on the channel | A substituted transfer request receives the member's private keys, the owner key included | The two contexts share no secret; the channel is the integration's (D-29), as in TH-49 | A shared secret between contexts |
| TH-04 | A2, or someone posing as an owner | An owner's repair anchor replaces every root: a relayed, stale or forged one roots the account's devices on the chain it names, a forged team or a version below a verified removal (review 013 C) | Nothing authenticates who sends it; the integration carries it outside the server, like invite links (hardening direction: server-controlled history) | Owner fingerprints (D-11) or key transparency |
| TH-45 | A7 or A9 with the session | An open vault with the session deletes the recovery wrap, sets up its own phrase as a first setup, and rotates; or writes wraps with the account key | Seen (the user is locked out) and undone by a support restore (SP-26); refusing the API route wouldn't stop raw writes (hardening direction: combined attack) | Server-side credential checks |
| TH-20 | A7 or A9 (account key) with the session | A planted wrap that opens with keys its published record doesn't match fails that team for the account, re-joins and repairs included, until support archives it (review 022 A) | Only the account key makes a wrap; telling a planted one from a server's forged record would need trusting the server (D-58) | Key transparency for member keys |
| SP-18, §10 | — (a reader that hasn't updated) | A roster entry naming a `member-keys` record of a newer format reads as `key_mismatch`, not `UNSUPPORTED_VERSION`, because a team's list leaves out records it can't read (D-58) | Otherwise a joiner stops the team by declaring an unknown version; readers ship before writers (§10) | A version check on roster entries |
| TH-04 | A2 | An existing member re-joining without an anchor, on a device with no vault anchor, while the server withholds its wraps, is a first contact (review 019 A, review 020) | The vault has no root there; the integration re-joins members only with an owner's anchor (D-59) | Owner fingerprints (D-11) or key transparency |

| TH-25 | A11 on an owner's account, or a holder of the owner capability | A team key version that fails its checks, at the next version, stops the team for every member, for good (review 025 C) | Availability; a chain can't leave a version out, and both fixes are costly (a server signature check, or support freeing a version identity) | A server-side signature check, or support freeing a version identity |


| TH-37 | A11 | Keys published, or a team created, under the account in a team where the vault holds no keys go unreported; members joining such a team see the account as its owner (review 030 C) | A session acts as the user in the product; listing an account's keys across teams needs a new store query; `secureAccount` with `teamIds` reports a listed team with no keys (D-60) | A store query for an account's published keys across teams |

| TH-28 | A2 | A wrap withheld while the account rotates stays with the retired version: the team reads `not-joined` after `rotate()` until support restores it (review 032 F) | Withholding is the server's; the archive restores it (SP-26) | — |
| TH-46 | A11 | A recovery wrap that doesn't parse, or whose `wrappedAccountKey` is garbled, disables the phrase until a setup with the PIN or a support restore; with no PIN, or with the PIN budget a session spent too (TH-44), a registered device or support only (review 033 1, review 043 E) | A garbled `wrappedAccountKey` can't be told from a wrong phrase; the mismatch is reported where it can be (D-56) | — |
| SP-16 | Another owner, A2, A11 | A team can end with listed owners and no keys: a departed account named owner again, a chain served from before an account became owner, wraps a session deletes (review 033 2) | Nothing in the chain says who deleted their wraps (D-65) | Owners' key custody in the chain |
| TH-17 | A6 | An owner key signs a version whose previous-key link wraps the wrong key: older items stop opening for every member, with no change reported, for good (review 037 A) | Write-once records; detection would only stop the team (TH-25); owner compromise group | Multi-owner approval |
| TH-20 | A7 or A9 with the open vault, with A2 | `rekey({ anchor })` through the open vault replaces the vault's anchor, the local anchor and the floor with no credential; a later `secureAccount` there carries the forged root (review 037 D) | A credential check stops nothing: the holder of the open vault writes the store directly (TH-45); server-controlled history | Owner fingerprints (D-11) or key transparency |
| TH-20 | A7 or A9 once, then A2 | A planted wrap survives `secureAccount` and the owner's-anchor repair (re-wrapped, then archived); a new device served it, with the repaired wrap withheld, opens the forged team `ready` (review 037 E) | Dropping a failed team's wraps at rotation is a new failure needing a human, for a combined attack; server-controlled history | Owner fingerprints (D-11) or key transparency |
| TH-20 | A9 in the vault, with A2 | A script that plants a floor and deletes the vault's anchor makes the vault read as one that never verified the team: `secureAccount` carries the planted floor (review 041 A) | Same outcome as 037-D by another route; telling a deleted anchor from none needs state the same script could delete; server-controlled history | Owner fingerprints (D-11) or key transparency |
| SP-07, TH-46 | A11, harmful with A2 | A replayed older wrap revision lowers the floor for new devices until the vault's next open (review 041 D) | The server could serve that older wrap itself (SP-07) | Key transparency |

| TH-13, SP-22 | A9 or A7 with A2 | A proven re-key copied while pending, from the vault or a session context, is approved when the server hides the newer one, after `secureAccount` too, silently until the newer keys are listed (review 065 A, 067 A) | Two actors; dropping pending re-keys from `secureAccount`'s rotation let the server alone drop held keys (review 067 A), and closing it needs the server to prove what it omits | Key transparency |
| TH-46, D-58 | A11 | An account-key wrap rewritten with an unknown `v` or `suite` makes status, warnings and that wrap's methods throw `UNSUPPORTED_VERSION`; this device's wrap, every unlock on the device (review 069 C) | Readers first: an older reader can't tell a newer writer's record from a session's; availability, repaired by a support restore or clearing the device's state | A wrap format `v2` |
| TH-50 | A4, A5 or A6 with A2 | A link shown again with `inboxLinkKey` seals to a key pair of the attacker's, for an inbox created or replaced after a removal too (review 045 A) | Two actors, the pair TH-50 accepts for items; a current-version rule would stop older links being shown again after every rotation | Key transparency or an owner-signed index (TH-50); a product that needs replacement to end access for shown links |
| SP-01, TH-49 | A6, A2 with A9, the account key holder | A zero team key sealed in a roster, a zero secret in a forged transfer or in a member keys wrap makes writes or signatures throw the wiped-key error (review 072 C) | Each actor already holds the enclosing key and can deny service otherwise; before plan 040 the same writes were sealed under the zero key | A second suite, or a record check of key secrets at parse time |
| TH-38 | A4 (a removed owner) with A2 | A new device of the remover is served the account's floor, still below the removal it wrote until its vault opens the team again, and opens the removed owner's fork `ready` (review 073 D); a `rekey` or `secureAccount` there writes the fork into the floor (073 E) | The session holds no account key (D-03): only the vault moves the floor; a session-to-vault channel for a two-actor attack | Owner fingerprints (D-11), key transparency |
| TH-38, TH-04 | A4 with A2 | A removed owner makes an invite anchored below the removal at any time; the join is proven in the fork (review 073 F) | Tickets bind no version; telling a fork apart needs a root above the removal | Key transparency |
| §11 | A5 or A11 with an integration server parsing JSON differently | Non-canonical JSON numbers (`1.0000000000000001`, `-0`, `1e0`) index a record under one identity while clients read another: `context_mismatch` (review 073 G2) | Fails closed; the canonical bytes are unchanged | — |
| SP-09, SP-26 | Two devices of the account, A2 widening the window | A write at the old version in a rotation's last round trip, or a window the server makes, is archived by the switch: a credential change undone, a team's wrap lost (review 073 C) | Closing it needs a server compare-and-set on the account's records, rejected for its cost (the user's decision, plan 041); credential changes before that round trip stop the rotation | A server contract rule with an account revision |
| D-69, D-70 | Whoever holds records handed out offline | A submission replaced under its id by anyone holding the inbox public key; the integration's metadata names the sender (review 085 A) | No write-once store offline; attribution was always the integration's (D-69) | A sender signature on submissions |
| D-45, D-70 | A8 with an earlier copy | Records handed out before a leaked phrase was replaced still open with it (review 085 B) | The copy is sealed to the phrase of its time; the user deletes it | — |
| TH-37, D-60 | A11 or A2 | Foreign keys a `warnings()` call already saw go unreported if the team's wraps are deleted or withheld before its second listing (review 087 A) | The same deletion before the call hides the team anyway; reporting it would raise a false theft alarm on every honest rotation made meanwhile | An account-wide store query for published keys (TH-37) |
| TH-23, D-71 | A10 | A `shareId` used again brings its revoked link back (review 089 H) | The secret is derived from the ids; random ids never repeat | — |
| TH-32, D-72 (draft) | A2, with a quantum computer later | An item whose `cc1` write was refused because the team switched opens from that refused record (review 095 B) | The window closes once the device has seen the switch; a server keeping it behind collects its `cc1` writes anyway (TH-05) | A new item key per attempt, without a new upload |
| TH-13, D-72 (draft) | A7 with A11, or A9 | A `member-kem` of a thief's, or an invalid one, locks a member out of the switched team or delays the switch until they re-key (review 095 C, D) | Availability only; new member keys, the answer to copied keys, repair it | — |

Out of scope or by design, not revisited: TH-16, TH-26, TH-27, TH-28, TH-35. (TH-31 has a row since review 049 A.)
