# Review 054: residuals, after plans 028 to 031

Mode: `residuals`, in this session. Scope: the ledger's residuals table (now 47 rows), the threat model's accepted dispositions, the deferred groups in the [hardening direction](../guides/direction.md#deferred-mechanisms), and the disclosure in `scope.md`, `integration.md` and `using.md`, at `188bb4d`. Read only, except the ledger and guide edits listed at the end.

## Checked

- **Baseline.** `check:spec` passes; `npm test` passes (826). Since review 043 (the last `residuals` review), the protocol gained D-67 to D-69 and plans 028 to 031.
- **Each reason, against the decisions since.**
  - Three rows were stale: A.
  - Every other reason still holds.
  - D-67 and D-69 accept new rows; they retire none.
  - D-68 changes two rows (TH-37, TH-43).
  - Plan 031's fixes (an owner's own keys, a squatted version) close behaviour that no row had accepted.
- **Revisit conditions.**
  - TH-37's row waited on D-32, which D-68 superseded: met, and the row is rewritten (A).
  - TH-04's first row named doconvoy sending invites through its server. doconvoy now uses owner-delivered links (its plan 127), and with bound invites (D-68) the join is closed on both sides once doconvoy migrates (047-A).
  - No other revisit condition has happened: no hybrid suite, threshold OPRF, multi-owner approval, key transparency or author signatures.
- **Chains among the rows added since review 043:**
  - TH-38 removed-owner fork with TH-43 unbound invites (A4 + A2): a link the removed owner issued dies on the real chain but verifies on their fork. It is inside 049 B's row: a joiner rooted below the removal is already exposed to the fork.
  - TH-43 with TH-37 (A11 + an earlier invitee): an unbound invite obtained from another invitee proves a session thief's first join. Two actors; now written in TH-37's row, and closed by bound invites.
  - TH-31 with TH-21: both are the server holding an inbox key, one group (links the server delivers).
  - TH-38 two-owner write (052 F) with `reconcile` at every owner session: the server alone, but each instance needs two owners acting in turn, and the remover's devices report it. It stays in the group.
  - No chain one actor runs alone reaches content or keys.
- **Groups.** Server-controlled history now holds 15 rows, up from 13 (049 B, 052 F): the direction guide's row is updated. Its first v2 project (key transparency or owner fingerprints, D-11) stands. The one product need behind 043 A, invites through the server, is closed once doconvoy migrates.
- **Disclosure (before a freeze).** Each residual an integrator or user must know is stated:
  - `scope.md`'s list covers first contact, split views (the two-owner write and the removed owner's fork included), held-back state, a retired account version, PIN brute force, submissions the server seals, and links the server delivers.
  - The integration guide states unbound invites, new links after removing an owner, confirming a removal from another owner's client, and recovery proofs on owners.
  - Nothing is missing.
- **Not checked:**
  - doconvoy's OPRF key rotation, and its cap per key id (the TH-09/TH-51 row's revisit);
  - its support restore authentication (TH-48).

## Findings

### A. Three ledger rows outdated by D-68 and D-69

- **Kind:** stale text (ledger). **Severity:** none. **Disposition:** corrected.
- **TH-37:** "invite proofs deferred (D-32)": rewritten. It now names the unproven approval and a thief's proof from an unbound invite, which bound invites close.
- **TH-43:** "whoever obtains an invite link": now unbound links, held by earlier invitees and removed members too; bound invites prove for their account alone.
- The "out of scope" line listed TH-31, which has a row since review 049 A.

### B. The server-controlled history group grew again

- **Kind:** residual group. **Severity:** medium (as its members). **Disposition:** report; the direction guide's row is updated (15 rows).
- No new mechanism is proposed: the group's v2 project (D-11 or key transparency) stands, as review 043 B said.

## Stop rule

No finding the action rule fixes. Since review 052: reviews 053 (`change`) and 054 (`residuals`) are clean. The next `adversarial` review, if clean, makes the protocol a freeze candidate.
