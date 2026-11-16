# Review 053: change, after plan 031 (review 052's fixes, bound invites)

Mode: `change`, in this session. Scope: plan 031 at `c9a196b` plus its edits. Read only.

## Checked

- **Baseline.** `check:spec` passes; `npm run typecheck` passes; `npm test` passes (826), `npm run test:fuzz` (29), `npm run build` and `npm run test:package`.
- **Properties → protocol.**
  - SP-24's bound-invite sentence is §4.2 (a ticket bound to another account proves nothing) and §6.4 step 3 (the joiner is refused).
  - SP-12's new verification line is §6.5 step 3.
  - SP-18's two new cases are §3.4 (an empty `FINAL` after a full chunk) and §4.2 (the consecutive history).
- **Threats → mechanism.**
  - TH-37: a bound invite proves nothing for another account (test: frank's forged record reads `none`; erin's join is refused).
  - TH-43 names earlier invitees and removed members.
  - TH-38 names two honest owners writing the same version.
- **Decisions → text.** D-68's "one-time" wording is gone from D-68 and the integration guide. D-68 states the amendment. 049-F's "a garbled entry is `MALFORMED_RECORD`" is replaced in the code and its test: such an entry is now left out.
- **Spec → code.**
  - The ticket's `optional<string> invitee` matches `ticketFields` and the regenerated vector, byte for byte (`signTicket` replays both the unbound and the bound signature).
  - `nextMemberKeysVersion` numbers from the consecutive history, as §5.9 now says.
- **Tests guard the fixes:** five mutations (A's rotation check, A's overview filter, B's binding, C, D), each restored, each failing its test.
- **Not checked:**
  - doconvoy: 047-A, and passing `accountId` to `createInvite`;
  - the Argon2id allocation error (052-D, unverified), added to the audit brief's area 1;
  - the learning course.

## Findings

None.
