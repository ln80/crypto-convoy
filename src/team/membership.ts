// What an owner sees and what `reconcile` may do on its own (§6.9, D-31, SP-22). Pure: no I/O, no keys.
import { toBase64url } from "../encoding/base64url.js";
import { hasValidRecoveryProof, inviteIssuer, keysHash, type MemberKeys } from "../records/member-keys.js";
import type { SignerRef } from "../records/common.js";
import type { Holder } from "./access.js";

/** Keys an owner reviewed: an approval holds for exactly these keys, named by version and keys hash (§6.5, D-55). */
export interface KeysHandle {
  readonly accountId: string;
  readonly memberKeysVersion: number;
  /** The keys hash (§4.2) of the record whose proof or custody was checked, in base64url. */
  readonly keysHash: string;
}

/** The handle naming exactly `keys` (D-55). */
export function handleOf(keys: MemberKeys): KeysHandle {
  return { accountId: keys.accountId, memberKeysVersion: keys.memberKeysVersion, keysHash: toBase64url(keysHash(keys)) };
}

/**
 * What vouches for an account's newest keys (§6.8, §6.9): only a recovery proof acts without a
 * human (D-38); an invite proof stands for the out-of-band check of a join's keys (D-68).
 */
export type ProofKind = "recovery" | "invite" | "none";

export type AccountStatus = "no-keys" | "awaiting-approval" | "approved" | "outdated" | "rekey-awaiting-approval";

/** One account, as an owner sees it (§6.9). */
export interface AccountOverview {
  readonly accountId: string;
  readonly status: AccountStatus;
  /** The newest published keys: pass this handle to `approve`. Absent for `no-keys`. */
  readonly keys?: KeysHandle;
  /** What vouches for `keys`. Absent for `no-keys`. */
  readonly proof?: ProofKind;
  /** For an `invite` proof: the owner who made the invite (§6.9). */
  readonly inviteIssuer?: string;
  /** For an `invite` proof: whether the invite named this account; an unbound one proves only possession of the link (D-68). */
  readonly inviteBound?: boolean;
  readonly isOwner: boolean;
  /** Whether the integration listed the account as active. */
  readonly active: boolean;
}

/** Something that needs an owner, with the operation that clears it (§6.9). */
export interface OwnerWarning {
  readonly code: "single-owner" | "members-awaiting-approval" | "rekeys-awaiting-approval" | "rotation-needed" | "invite-shared";
  readonly accountIds: readonly string[];
  readonly action: "setOwners" | "approve" | "reconcile";
}

export interface TeamOverview {
  readonly version: number;
  readonly owners: readonly string[];
  readonly accounts: readonly AccountOverview[];
  readonly warnings: readonly OwnerWarning[];
  /** The algorithm suite of the current version (§15.3). */
  readonly suite: string;
  /**
   * With `postQuantum` on, or in a switched team: the accounts holding the current version or
   * awaiting approval that have published no valid post-quantum key. The team switches once no
   * holder is left here; in a switched team, their new keys can't be approved.
   */
  readonly withoutPostQuantumKey?: readonly string[];
}

export type HumanReason = "awaiting-approval" | "outdated" | "rekey-unproven" | "owner-rekey" | "inactive-owner" | "no-post-quantum-key";

/**
 * What `reconcile` leaves to a human, with the handle to approve if that's the answer. For
 * `no-post-quantum-key` it isn't yet: the account must first open the team, which publishes its key, or make new keys if someone
 * else published one for them (`foreign-member-keys`, §15.2).
 */
export interface NeedsHuman {
  readonly accountId: string;
  readonly reason: HumanReason;
  readonly keys?: KeysHandle;
  readonly proof?: ProofKind;
}

export interface MembershipSnapshot {
  readonly version: number;
  readonly owners: readonly string[];
  /** The current version's owner list, with signing keys: tickets are checked against it (§4.2). */
  readonly ownerKeys: readonly SignerRef[];
  /** The calling owner: never removed. */
  readonly self: string;
  /** Holders of the current version: its roster (D-37). */
  readonly holders: readonly Holder[];
  /** Every published `member-keys` record of the team, by account, ascending versions. */
  readonly keys: ReadonlyMap<string, readonly MemberKeys[]>;
  /** Accounts without the current version that held an older one. */
  readonly heldBefore: ReadonlySet<string>;
  /** The caller's published keys versions whose bundle its session holds: only those self-approve (D-47). */
  readonly selfHeld: ReadonlySet<number>;
  readonly active: ReadonlySet<string>;
  /** The current version's suite id. */
  readonly suite: string;
  /** Absent with `postQuantum` off in a `cc1` team: no `member-kem` record is read (§15.3). */
  readonly postQuantum?: PostQuantumState;
}

export interface PostQuantumState {
  /** The current version is in the post-quantum suite. */
  readonly switched: boolean;
  /** Whether a post-quantum version keeping every holder stays within the record size. */
  readonly fits: boolean;
  /** Whether these published keys have a valid `member-kem`. */
  has(keys: MemberKeys): boolean;
}

export interface ReconcilePlan {
  readonly rotate: boolean;
  /** Nothing else to do, and the team can move to the post-quantum suite: a rotation keeping everyone (§15.3). */
  readonly switchSuite: boolean;
  readonly remove: readonly string[];
  readonly approveRekeys: readonly KeysHandle[];
  readonly needsHuman: readonly NeedsHuman[];
}

/** The newest keys an account holds the current version with. */
function heldKeys(snapshot: MembershipSnapshot, accountId: string): MemberKeys | undefined {
  const held = snapshot.holders.filter((h) => h.accountId === accountId).sort((a, b) => b.memberKeysVersion - a.memberKeysVersion)[0];
  return held && snapshot.keys.get(accountId)?.find((k) => k.memberKeysVersion === held.memberKeysVersion);
}

function proofOf(snapshot: MembershipSnapshot, newest: MemberKeys, status: AccountStatus): { proof: ProofKind; inviteIssuer?: string; inviteBound?: boolean } {
  // An invite proves only a first join: an account that holds no version yet (§4.2, SP-24).
  if (status === "awaiting-approval") {
    const invite = inviteIssuer(newest, snapshot.ownerKeys);
    return invite ? { proof: "invite", inviteIssuer: invite.issuer, inviteBound: invite.bound } : { proof: "none" };
  }
  const held = heldKeys(snapshot, newest.accountId);
  // Recovery proves a re-key only against the recovery key of the keys held now (§4.2).
  const proven = held && newest.memberKeysVersion > held.memberKeysVersion && hasValidRecoveryProof(newest, held.recoveryPublicKey);
  return { proof: proven ? "recovery" : "none" };
}

/**
 * `invite-shared` (§6.9, TH-43): an account proven by an invite whose public key another account's
 * published record also carries: one link used twice.
 */
function sharedInvites(snapshot: MembershipSnapshot, accounts: readonly AccountOverview[]): string[] {
  const shared = new Set<string>();
  for (const a of accounts) {
    if (a.proof !== "invite") continue;
    const own = snapshot.keys.get(a.accountId)!.at(-1)!.invite!.publicKey;
    for (const [accountId, records] of snapshot.keys) {
      if (accountId === a.accountId) continue;
      if (records.some((r) => r.invite && r.suite.equal(r.invite.publicKey, own))) shared.add(a.accountId).add(accountId);
    }
  }
  return [...shared].sort();
}

function statusOf(snapshot: MembershipSnapshot, accountId: string, newest: MemberKeys | undefined): AccountStatus {
  if (!newest) return "no-keys";
  const held = snapshot.holders.filter((h) => h.accountId === accountId).map((h) => h.memberKeysVersion);
  if (held.includes(newest.memberKeysVersion)) return "approved";
  // Only newer keys are a re-key; the snapshot refuses a held version the list hides (review 057 A).
  if (held.length > 0) return "rekey-awaiting-approval";
  return snapshot.heldBefore.has(accountId) ? "outdated" : "awaiting-approval";
}

/** Every account the integration lists or that holds the current version (§6.9). */
export function overviewOf(snapshot: MembershipSnapshot): TeamOverview {
  const ids = [...new Set([...snapshot.active, ...snapshot.holders.map((h) => h.accountId)])].sort();
  const accounts = ids.map((accountId): AccountOverview => {
    const newest = snapshot.keys.get(accountId)?.at(-1);
    const status = statusOf(snapshot, accountId, newest);
    const base = { accountId, status, isOwner: snapshot.owners.includes(accountId), active: snapshot.active.has(accountId) };
    if (!newest) return base;
    return { ...base, keys: handleOf(newest), ...proofOf(snapshot, newest, status) };
  });

  const warnings: OwnerWarning[] = [];
  const of = (pick: (a: AccountOverview) => boolean) => accounts.filter(pick).map((a) => a.accountId);
  if (snapshot.owners.length === 1) warnings.push({ code: "single-owner", accountIds: [...snapshot.owners], action: "setOwners" });
  const waiting = of((a) => a.active && (a.status === "awaiting-approval" || a.status === "outdated"));
  if (waiting.length > 0) warnings.push({ code: "members-awaiting-approval", accountIds: waiting, action: "approve" });
  // The caller's own new keys are offered only when its session holds them (D-47, review 052 A).
  const rekeys = of(
    (a) => a.active && a.status === "rekey-awaiting-approval" && (a.accountId !== snapshot.self || snapshot.selfHeld.has(a.keys!.memberKeysVersion)),
  );
  if (rekeys.length > 0) warnings.push({ code: "rekeys-awaiting-approval", accountIds: rekeys, action: "approve" });
  const inactive = of((a) => !a.active && a.status !== "no-keys" && snapshot.holders.some((h) => h.accountId === a.accountId));
  if (inactive.length > 0) warnings.push({ code: "rotation-needed", accountIds: inactive, action: "reconcile" });
  const shared = sharedInvites(snapshot, accounts);
  if (shared.length > 0) warnings.push({ code: "invite-shared", accountIds: shared, action: "approve" });
  const { postQuantum } = snapshot;
  return {
    version: snapshot.version,
    owners: [...snapshot.owners],
    accounts,
    warnings,
    suite: snapshot.suite,
    ...(postQuantum ? { withoutPostQuantumKey: of((a) => lacksPostQuantumKey(snapshot, postQuantum, a)) } : {}),
  };
}

/** The keys an account holds, and those it waits to have approved: a rotation seals to either (§15.3). */
function lacksPostQuantumKey(snapshot: MembershipSnapshot, postQuantum: PostQuantumState, account: AccountOverview): boolean {
  const held = heldKeys(snapshot, account.accountId);
  const newest = snapshot.keys.get(account.accountId)?.at(-1);
  return [held, newest].some((keys) => keys !== undefined && !postQuantum.has(keys));
}

/**
 * What `reconcile` may do alone (§6.9, SP-22): remove inactive holders who aren't owners,
 * approve recovery-proven re-keys of members who aren't owners, and approve the caller's own
 * re-key to keys its session holds (D-47). Everything that would widen access otherwise, or add
 * or remove an owner, needs a human.
 */
export function planReconcile(snapshot: MembershipSnapshot): ReconcilePlan {
  const { accounts } = overviewOf(snapshot);
  const holding = new Set(snapshot.holders.map((h) => h.accountId));

  const remove: string[] = [];
  const approveRekeys: KeysHandle[] = [];
  const needsHuman: NeedsHuman[] = [];
  const approveRekey = (a: AccountOverview) => {
    // A switched team can't seal to keys with no post-quantum key: the account keeps those it holds (§15.3).
    if (snapshot.postQuantum?.switched && !snapshot.postQuantum.has(snapshot.keys.get(a.accountId)!.at(-1)!)) human(a, "no-post-quantum-key");
    else approveRekeys.push(a.keys!);
  };
  const human = (a: AccountOverview, reason: HumanReason) =>
    needsHuman.push({ accountId: a.accountId, reason, ...(a.keys ? { keys: a.keys } : {}), ...(a.proof ? { proof: a.proof } : {}) });

  for (const a of accounts) {
    if (!a.active) {
      if (!holding.has(a.accountId) || a.accountId === snapshot.self) continue;
      // Removing an owner changes the owner list: never automatic.
      if (a.isOwner) human(a, "inactive-owner");
      else remove.push(a.accountId);
      continue;
    }
    switch (a.status) {
      case "rekey-awaiting-approval":
        // An owner's re-key: only the caller's own, to keys its session holds and its recovery key
        // proves (D-47): a server hiding newer bundles can make an older one the session holds, which a
        // thief made, read as its newest; the thief can't prove it (review 063 A).
        if (a.isOwner) {
          if (a.accountId === snapshot.self && snapshot.selfHeld.has(a.keys!.memberKeysVersion) && a.proof === "recovery") approveRekey(a);
          else human(a, "owner-rekey");
        }
        else if (a.proof === "recovery") approveRekey(a);
        else human(a, "rekey-unproven");
        break;
      case "awaiting-approval":
        human(a, "awaiting-approval");
        break;
      case "outdated":
        human(a, "outdated");
        break;
      default:
        break;
    }
  }
  const rotate = remove.length > 0 || approveRekeys.length > 0;
  return { rotate, switchSuite: !rotate && canSwitch(snapshot), remove, approveRekeys, needsHuman };
}

/** Whether every holder's keys, as they are, can receive a first post-quantum version (§15.3). */
function canSwitch(snapshot: MembershipSnapshot): boolean {
  const { postQuantum, holders } = snapshot;
  if (!postQuantum || postQuantum.switched || !postQuantum.fits) return false;
  return holders.every((h) => {
    const keys = snapshot.keys.get(h.accountId)?.find((k) => k.memberKeysVersion === h.memberKeysVersion);
    return keys !== undefined && postQuantum.has(keys);
  });
}
