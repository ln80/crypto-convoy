# Plan 049: the owner's quiet check reads no history

Status: approved by the user (2026-12-25), done. Design: [review 096, finding A](../reviews/096-integration-cost.md). Spec: D-73, §6.9.

## Change

`overview` and `reconcile` read the team's history only when an account of the active list has published keys and doesn't hold the current version. Approvals check the full history as before.

- **Delta:** one condition; one history walk replaces two in `TeamOwner.#snapshot`.
- **Budget:** free. It deletes more code than it adds, with no new state, fallback, duty or error.
- **Product cost:** integrators none; users none; reach better on slow networks and new browsers; API unchanged.

## Steps

1. Spec: D-73, §6.9, scope sizing, SP-12 Limit, SP-22 verification.
2. `src/team/owner.ts`.
3. Tests: `chain-history.test.ts` (quiet checks and removals read no history, an account waiting for access still does), `member-rekey.test.ts` (the Limit, then the refusals).

## Notes

- `chain-history.test.ts` had a test whose first overview no longer read the history, so it would have proved nothing. It now has an account waiting for access, and asserts that version 1 was read.
- Mutations, each caught: always reading, never reading, ignoring the active list, no check in the snapshot, no check at the approval.
- Records, labels and vectors are untouched.

## Change review

Same session, no fresh-context reviewer. Checked who can use the narrower check:

- **The server** can hide newer keys of an inactive account unnoticed. It gains nothing: `reconcile` never plans an approval for an account outside the active list, and `approve` reads the history itself.
- **The active list** comes from the integration (SP-22). Leaving an account out already removes its access; it can't make retired keys approvable.
- **Current holders** stay pinned by the roster's keys hash. Their re-key goes through an approval, which reads the history.

No finding beyond the Limit recorded in SP-12 and the ledger.
