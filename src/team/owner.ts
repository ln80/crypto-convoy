// Owner operations (§6.5–§6.9): one object per admin intent, plain data in and out (D-31).
// Every access change is a rotation whose roster lists the recipients (D-37).
import { toBase64url } from "../encoding/base64url.js";
import { ConvoyError, isConvoyError, malformed, trustFailure } from "../errors.js";
import { callPort } from "../ports.js";
import { checkId } from "../encoding/json.js";
import { encodeInvite } from "../encoding/link.js";
import { keysHash, parseListedMemberKeys, signTicket, type MemberKeys } from "../records/member-keys.js";
import { listedMemberKem, type MemberKem } from "../records/member-kem.js";
import { versionFits, type TeamKeyVersion } from "../records/team-key-version.js";
import { POST_QUANTUM_SUITE } from "../suites/registry.js";
import type { Suite } from "../suites/suite.js";
import type { Holder } from "./access.js";
import { commitTeam } from "./context.js";
import {
  overviewOf,
  planReconcile,
  type KeysHandle,
  type MembershipSnapshot,
  type NeedsHuman,
  type ReconcilePlan,
  type TeamOverview,
} from "./membership.js";
import { recipientFromKeys, versionOp, type Recipient } from "./rotation.js";
import type { SessionInternals } from "./session.js";

export interface RotationOptions {
  /** Holders of the current version that receive the new one: an allowlist (§6.6). The caller is always kept. */
  readonly keep: readonly string[];
  /**
   * Keys approved by this rotation, each pinned to the version the owner reviewed (§6.5, §6.8):
   * a holder's new keys replace its old ones; an account that holds nothing is added.
   */
  readonly approve?: readonly KeysHandle[];
}

export interface ReconcileOptions {
  /** Return the plan without writing anything. */
  readonly dryRun?: boolean;
}

/** What `reconcile` did (or, with `dryRun`, would do), and what it leaves to a human (§6.9). */
export interface ReconcileReport {
  readonly dryRun: boolean;
  /** The version a rotation created (or would create). */
  readonly rotatedTo?: number;
  readonly removed: readonly string[];
  readonly approvedRekeys: readonly string[];
  readonly needsHuman: readonly NeedsHuman[];
}

/** What an approval or a removal did: the rotation it made and the keys it approved. */
export interface ChangeReport {
  readonly rotatedTo: number;
  readonly approved: readonly string[];
}

/**
 * Owner operations on one team. Get it with `team.owner()`; every call checks again that the
 * caller owns the current version (`NOT_AN_OWNER`), so a stale object can't act after a removal.
 */
export class TeamOwner {
  readonly #core: SessionInternals;

  /** @internal Use `team.owner()`. */
  constructor(core: SessionInternals) {
    this.#core = core;
  }

  /** The current team key version. */
  get version(): number {
    return this.#core.current().version;
  }

  /**
   * An invite for a link the owner delivers outside the server (§3.5, §6.4, D-68): the current
   * version's anchor, a fresh invite seed and the ticket this owner signs for its public key.
   * Nothing is stored. The value is a secret: whoever holds it can make a proven join (TH-43).
   * Catches up to this context's anchor first, as writes do: a link made after a removal this
   * device verified is rooted above it (review 061 D). Throws `NOT_GRANTED`, `NOT_AN_OWNER`, `TRUST_FAILURE`.
   */
  async createInvite(options: { accountId?: string } = {}): Promise<string> {
    // Bound to the invitee's account, the proof counts for that account alone (review 052 B).
    if (options.accountId !== undefined) checkId(options.accountId);
    this.#core.ownerSigner();
    await this.#core.catchUp();
    const signer = this.#core.ownerSigner();
    const { suite } = this.#core.ports;
    const seed = suite.generateSigningSeed();
    const pair = suite.signingKeyPair(seed);
    try {
      const ticketSignature = signTicket(suite, signer.secretKey, this.#core.teamId, pair.publicKey, options.accountId);
      return encodeInvite({ anchor: { version: this.#core.current().version, hash: this.#core.currentHash() }, seed, ticketSignature });
    } finally {
      suite.wipe(seed, pair.secretKey);
    }
  }

  /**
   * Each listed or holding account's status, newest keys and their proof, and the warnings
   * that need a human (§6.9). `activeAccountIds` are the accounts the integration considers members.
   */
  async overview(activeAccountIds: readonly string[]): Promise<TeamOverview> {
    this.#core.ownerSigner();
    return overviewOf(await this.#snapshot(activeAccountIds));
  }

  /**
   * Does what needs no human judgement (§6.9, SP-22): rotates out holders no longer active
   * (never owners), and approves recovery-proven re-keys of members who aren't owners. Never
   * widens access otherwise and never changes the owner list. With `postQuantum` on and nothing else
   * to do, it moves the team to the post-quantum suite once every holder has a key (§15.3), changing
   * nobody's access. Run it at every owner session.
   * Throws `NOT_AN_OWNER`, `STALE_VERSION` (twice in a row), `TRUST_FAILURE`.
   */
  async reconcile(activeAccountIds: readonly string[], options: ReconcileOptions = {}): Promise<ReconcileReport> {
    for (let attempt = 0; ; attempt++) {
      this.#core.ownerSigner();
      const snapshot = await this.#snapshot(activeAccountIds);
      const plan = planReconcile(snapshot);
      if (options.dryRun) return report(plan, true, plan.rotate || plan.switchSuite ? snapshot.version + 1 : undefined);
      try {
        return await this.#apply(snapshot, plan);
      } catch (error) {
        // Another owner wrote first: reload, plan once more (§6.9).
        if (attempt > 0 || !isConvoyError(error, "STALE_VERSION")) throw error;
        await this.#core.reload();
      }
    }
  }

  /**
   * Approves the keys in `handles` (from `overview`), each pinned to the version reviewed, in one
   * rotation keeping every holder (§6.5, §6.8): joiners are added, re-keyed holders get their new
   * keys. Throws `STALE_VERSION` if newer keys were published since, `NOT_AN_OWNER`.
   */
  async approve(handles: readonly KeysHandle[]): Promise<ChangeReport> {
    const keep = (await this.#holders()).map((h) => h.accountId);
    const { version } = await this.rotate({ keep, approve: handles });
    return { rotatedTo: version, approved: handles.map((h) => h.accountId) };
  }

  /**
   * A rotation keeping every holder but `accountIds` (§6.6). Removing an owner is `setOwners`;
   * the caller's own id is `MALFORMED_RECORD`: leaving is `leaveTeam` (review 061 E).
   */
  async remove(accountIds: readonly string[]): Promise<ChangeReport> {
    if (accountIds.includes(this.#core.accountId)) throw malformed();
    const keep = (await this.#holders()).map((h) => h.accountId).filter((id) => !accountIds.includes(id));
    const { version } = await this.rotate({ keep });
    return { rotatedTo: version, approved: [] };
  }

  /**
   * Every owner change is a rotation carrying the new owner list (§6.7, D-13). Keeps every
   * current holder unless `keep` says otherwise; new owners hold the current version or have keys
   * it approves. An owner neither kept nor approved is `MALFORMED_RECORD`, before anything is built.
   */
  async setOwners(owners: readonly string[], options: Partial<RotationOptions> = {}): Promise<{ version: number; recipients: string[] }> {
    const keep = options.keep ?? (await this.#holders()).map((h) => h.accountId);
    const { version, recipients } = await this.#rotate({ ...options, keep }, owners);
    return { version: version!, recipients };
  }

  /** Accounts in the current roster that one of `ownerIds` signed: review them before removing those owners (§6.7 step 3). */
  async grantedBy(ownerIds: readonly string[]): Promise<string[]> {
    return [...new Set((await this.#holders()).filter((h) => ownerIds.includes(h.signer.accountId)).map((h) => h.accountId))];
  }

  /**
   * Low level: creates the next team key version for the kept holders and the approved keys
   * (§6.6). Accounts left out lose access to it; an owner left out is `MALFORMED_RECORD`. Throws `NOT_AN_OWNER`, `STALE_VERSION`,
   * `MALFORMED_RECORD` (over the §2 bounds).
   */
  async rotate(options: RotationOptions): Promise<{ version: number; recipients: string[] }> {
    const { version, recipients } = await this.#rotate(options, undefined);
    return { version: version!, recipients };
  }

  async #apply(snapshot: MembershipSnapshot, plan: ReconcilePlan): Promise<ReconcileReport> {
    if (!plan.rotate && !plan.switchSuite) return report(plan, false, undefined);
    const keep = snapshot.holders.map((h) => h.accountId).filter((id) => !plan.remove.includes(id));
    // Keys published since the plan drop their approval, never the rest of the rotation (D-64).
    const done = await this.#rotate({ keep, approve: plan.approveRekeys }, undefined, { removals: plan.remove.length, switchSuite: plan.switchSuite });
    const approveRekeys = plan.approveRekeys.filter((h) => !done.dropped.includes(h.accountId));
    // Reported as the plan does, when the key went missing since (§15.3, review 095 E).
    const withoutKey = plan.approveRekeys
      .filter((h) => done.withoutKey.includes(h.accountId))
      .map((keys): NeedsHuman => ({ accountId: keys.accountId, reason: "no-post-quantum-key", keys, proof: "recovery" }));
    return report({ ...plan, approveRekeys, needsHuman: [...plan.needsHuman, ...withoutKey] }, false, done.version);
  }

  /**
   * Whether these are exactly the keys of the newest bundle this session holds (§4.3, D-47): an older
   * bundle still held, re-wrapped by `secureAccount` or not yet cleaned up, is never approved by
   * possession, so a thief's keys can't come back when the server hides the newer ones (review 061 A).
   */
  #holdsOwn(keys: MemberKeys): boolean {
    const { suite } = this.#core.ports;
    const own = newestOwn(this.#core.ownKeys());
    return own !== undefined && own.memberKeysVersion === keys.memberKeysVersion && suite.equal(keysHash(own), keysHash(keys));
  }

  /**
   * The highest keys version each account held in any roster down to version 1, pinned by hash (§6.2,
   * §6.8, §6.9): keys listed below it are retired ones, with the newer record hidden (reviews 057 A,
   * 061 B). The older records are fetched once per session, as the overview's `outdated` check does.
   */
  async #heldVersions(): Promise<Map<string, number>> {
    const chain = await this.#core.chainFrom(1);
    const held = new Map<string, number>();
    for (const record of chain.records) {
      for (const entry of record.roster) held.set(entry.accountId, Math.max(held.get(entry.accountId) ?? 0, entry.memberKeysVersion));
    }
    return held;
  }

  #holders(): Promise<Holder[]> {
    return this.#core.holdersOf(this.#core.current().version);
  }

  /** Every published `member-keys` record of the team, by account, ascending versions. */
  async #allKeys(): Promise<Map<string, MemberKeys[]>> {
    const { ports, teamId } = this.#core;
    const jsons = await callPort(() => ports.store.list({ type: "member-keys", teamId }));
    const byAccount = new Map<string, MemberKeys[]>();
    // A record that fails its checks is left out before the duplicate check (D-58).
    for (const keys of parseListedMemberKeys(jsons, { teamId })) {
      byAccount.set(keys.accountId, [...(byAccount.get(keys.accountId) ?? []), keys]);
    }
    for (const list of byAccount.values()) this.#ascending(list);
    return byAccount;
  }

  /** Sorts by version; two records for one version are the server's equivocation (D-55). Throws `TRUST_FAILURE`. */
  #ascending(list: MemberKeys[]): MemberKeys[] {
    list.sort((a, b) => a.memberKeysVersion - b.memberKeysVersion);
    if (list.some((k, i) => i > 0 && k.memberKeysVersion === list[i - 1]!.memberKeysVersion)) throw this.#core.markUnverified(trustFailure("key_mismatch"));
    return list;
  }

  /**
   * The team's valid post-quantum keys, by member keys (§15.2), when a rotation or an overview needs
   * them: with `postQuantum` on, or in a switched team. Undefined otherwise, and nothing is asked.
   */
  async #memberKems(current: TeamKeyVersion): Promise<((keys: MemberKeys) => MemberKem | undefined) | undefined> {
    const { ports, teamId } = this.#core;
    if (!ports.settings.postQuantum && !current.suite.kem) return undefined;
    const jsons = await callPort(() => ports.store.list({ type: "member-kem", teamId }));
    const checked = new Map<MemberKeys, MemberKem | undefined>();
    return (keys) => {
      if (!checked.has(keys)) checked.set(keys, listedMemberKem(jsons, keys));
      return checked.get(keys);
    };
  }

  /** The suite of the next version (§15.3): never back once switched, and never a mixed roster. */
  #versionSuite(current: TeamKeyVersion, recipients: readonly Recipient[], owners: TeamKeyVersion["owners"], createdAt: number): Suite {
    const { suite, settings } = this.#core.ports;
    if (current.suite.kem) return current.suite;
    if (!settings.postQuantum || recipients.some((r) => !r.kemPublicKey)) return suite;
    return this.#fits(current, recipients, owners, createdAt) ? POST_QUANTUM_SUITE : suite;
  }

  #fits(current: TeamKeyVersion, roster: readonly Pick<Holder, "accountId" | "memberKeysVersion">[], owners: TeamKeyVersion["owners"], createdAt: number): boolean {
    const { teamId, version } = current;
    return versionFits(POST_QUANTUM_SUITE, { teamId, version: version + 1, owners, roster, createdAt, signer: this.#core.ownerSigner().ref });
  }

  /**
   * The keys an owner reviewed, if they are still the account's newest with the reviewed keys hash:
   * keys published after the review, or replaced ones, are never approved (§6.5, §6.8, D-55).
   * Throws `NOT_GRANTED`, `STALE_VERSION`, `TRUST_FAILURE` (another record for the reviewed version).
   */
  async #reviewedKeys(handle: KeysHandle, published: ReadonlyMap<string, MemberKeys[]>, held: () => Promise<Map<string, number>>): Promise<MemberKeys> {
    const newest = published.get(handle.accountId)?.at(-1);
    if (!newest) throw new ConvoyError("NOT_GRANTED");
    if (newest.memberKeysVersion !== handle.memberKeysVersion) throw new ConvoyError("STALE_VERSION");
    if (toBase64url(keysHash(newest)) !== handle.keysHash) throw this.#core.markUnverified(trustFailure("key_mismatch"));
    // Never below keys the account held in any loaded version: the server hid the newer record, and
    // these keys are retired (reviews 057 A, 061 B).
    if (((await held()).get(handle.accountId) ?? 0) > newest.memberKeysVersion) throw this.#core.markUnverified(trustFailure("key_mismatch"));
    return newest;
  }

  async #snapshot(activeAccountIds: readonly string[]): Promise<MembershipSnapshot> {
    const core = this.#core;
    const current = core.current();
    const holders = await this.#holders();
    const keys = await this.#allKeys();
    const holding = new Set(holders.map((h) => h.accountId));
    // The held keys are the ones the roster pins: a proof is checked against their recovery key (§4.2),
    // so a record the server serves for a held version must have the roster's keys hash. It must be
    // listed too: hiding it would make older, retired keys read as the account's newest (review 057 A).
    const { suite } = core.ports;
    for (const holder of holders) {
      const record = keys.get(holder.accountId)?.find((k) => k.memberKeysVersion === holder.memberKeysVersion);
      if (!record || !suite.equal(keysHash(record), holder.keysHash)) throw core.markUnverified(trustFailure("key_mismatch"));
    }
    // An account's newest listed keys are never below keys it held in an older version either: an
    // outdated account would be re-admitted with keys it retired (review 061 B).
    for (const [accountId, version] of await this.#heldVersions()) {
      const newest = keys.get(accountId)?.at(-1);
      if (newest && newest.memberKeysVersion < version) throw core.markUnverified(trustFailure("key_mismatch"));
    }

    // Accounts with keys but no current access: did they hold an older version (outdated) or never (§6.9)?
    const heldBefore = new Set<string>();
    const inRoster = (records: readonly { version: number; roster: readonly { accountId: string }[] }[], accountId: string) =>
      records.some((r) => r.version < current.version && r.roster.some((e) => e.accountId === accountId));
    let chain = await core.chainFrom(current.version);
    const candidates = [...keys.keys()].filter((id) => !holding.has(id));
    for (const id of candidates) if (inRoster(chain.records, id)) heldBefore.add(id);
    const unresolved = candidates.filter((id) => !heldBefore.has(id));
    if (unresolved.length > 0 && chain.records[0]!.version > 1) {
      // Older rosters may lie below the loaded chain: reach version 1, pinned by hash (§6.2).
      chain = await core.chainFrom(1);
      for (const id of unresolved) if (inRoster(chain.records, id)) heldBefore.add(id);
    }

    // Keys the caller holds: its newest bundle, with the same version and keys hash as the published
    // record (§4.3, D-47); an older bundle never counts (review 061 A).
    const selfHeld = new Set(
      [newestOwn(core.ownKeys())]
        .filter((own): own is MemberKeys => own !== undefined)
        .filter((own) => keys.get(core.accountId)?.some((k) => k.memberKeysVersion === own.memberKeysVersion && suite.equal(keysHash(k), keysHash(own))))
        .map((own) => own.memberKeysVersion),
    );

    const kemOf = await this.#memberKems(current);
    const switched = current.suite.kem !== undefined;
    const fits = () => this.#fits(current, holders, current.owners, core.ports.clock.now());
    return {
      suite: current.suite.id,
      ...(kemOf ? { postQuantum: { switched, fits: switched || fits(), has: (k: MemberKeys) => kemOf(k) !== undefined } } : {}),
      version: current.version,
      owners: current.owners.map((o) => o.accountId),
      ownerKeys: current.owners,
      self: core.accountId,
      selfHeld,
      holders,
      keys,
      heldBefore,
      active: new Set(activeAccountIds),
    };
  }

  /** One set of keys per account: approved newest keys, or the keys it holds (§6.6 step 2). */
  async #recipients(current: TeamKeyVersion, holders: readonly Holder[], options: RotationOptions, dropStale: boolean): Promise<{ recipients: Recipient[]; dropped: string[]; withoutKey: string[] }> {
    const { suite } = this.#core.ports;
    // One listing of the team's keys, read here, after the rotation's catch-up, never an overview's: the
    // freshness check below needs what is published now (D-55, D-64, review 079 B). The rosters down to
    // version 1 are read once per rotation, and only if something is approved.
    const published = await this.#allKeys();
    const kemOf = await this.#memberKems(current);
    const switched = current.suite.kem !== undefined;
    let heldVersions: Promise<Map<string, number>> | undefined;
    const held = () => (heldVersions ??= this.#heldVersions());
    // Approved keys: a holder's replacement, or a new member (§6.5). For reconcile, keys no longer the
    // account's newest drop that approval, and the account keeps the keys it holds (D-64).
    const approved: MemberKeys[] = [];
    const dropped: string[] = [];
    const withoutKey: string[] = [];
    for (const handle of options.approve ?? []) {
      try {
        const keys = await this.#reviewedKeys(handle, published, held);
        // The caller's own keys are approved only when this session holds them (D-47), in every
        // rotation, not only in reconcile: keys someone published under the caller's account would
        // take its owner key and its access (review 052 A).
        if (keys.accountId === this.#core.accountId && !this.#holdsOwn(keys)) throw trustFailure("key_mismatch");
        // Nothing to seal a switched team's key to: the account publishes one when it opens the team (§15.3).
        if (switched && !kemOf?.(keys)) {
          // Keys the current version is already sealed to: hidden, as below.
          if (holders.some((h) => h.accountId === keys.accountId && h.memberKeysVersion === keys.memberKeysVersion)) throw this.#core.markUnverified(trustFailure("key_mismatch"));
          if (!dropStale) throw malformed();
          withoutKey.push(handle.accountId);
          dropped.push(handle.accountId);
          continue;
        }
        approved.push(keys);
      } catch (error) {
        if (!dropStale || !isConvoyError(error, "STALE_VERSION")) throw error;
        dropped.push(handle.accountId);
      }
    }
    const newest = new Map<string, Holder>();
    for (const h of holders) {
      const seen = newest.get(h.accountId);
      if (!seen || h.memberKeysVersion > seen.memberKeysVersion) newest.set(h.accountId, h);
    }
    const recipients: Recipient[] = [];
    for (const [accountId, holder] of newest) {
      if (approved.some((k) => k.accountId === accountId)) continue;
      // The keys held, resolved from their published record and checked against the pinned hash.
      const keys = published.get(accountId)?.find((k) => k.memberKeysVersion === holder.memberKeysVersion);
      if (!keys || !suite.equal(keysHash(keys), holder.keysHash)) throw this.#core.markUnverified(trustFailure("key_mismatch"));
      const kem = kemOf?.(keys);
      // An honest owner sealed the current version to one: hidden, or a stolen owner key signed it (§15.3).
      if (switched && !kem) throw this.#core.markUnverified(trustFailure("key_mismatch"));
      recipients.push(recipientFromKeys(keys, kem));
    }
    for (const keys of approved) recipients.push(recipientFromKeys(keys, kemOf?.(keys)));
    return { recipients, dropped, withoutKey };
  }

  /** With `reconcile`, stale approvals are dropped and nothing is written when nothing is left (no `version`). */
  async #rotate(
    options: RotationOptions,
    newOwners: readonly string[] | undefined,
    reconcile?: { removals: number; switchSuite: boolean },
  ): Promise<{ version?: number; recipients: string[]; dropped: string[]; withoutKey: string[] }> {
    const core = this.#core;
    // Built on the newest version this device verified, never below it (review 059 B): one another
    // context saw is a conflict, as if the server had refused the write (STALE_VERSION, §6.6 step 5).
    const before = core.current().version;
    core.ownerSigner();
    await core.catchUp({ rotation: true });
    if (core.current().version !== before) throw new ConvoyError("STALE_VERSION");
    const signer = core.ownerSigner();
    const current = core.current();
    const kept = (await this.#holders()).filter((h) => h.accountId === core.accountId || options.keep.includes(h.accountId));
    const owners = newOwners ?? current.owners.map((o) => o.accountId);
    // A caller's mistake, refused before anything is built: every owner must receive the new version (§6.7, §9).
    const receiving = (id: string) => kept.some((h) => h.accountId === id) || (options.approve ?? []).some((a) => a.accountId === id);
    if (owners.some((id) => !receiving(id))) throw malformed();
    const { recipients, dropped, withoutKey } = await this.#recipients(current, kept, options, reconcile !== undefined);
    const ownerRefs = recipients.filter((r) => owners.includes(r.accountId));
    const versionSuite = this.#versionSuite(current, recipients, ownerRefs, core.ports.clock.now());
    const switching = reconcile?.switchSuite === true && versionSuite !== current.suite;
    // Nothing left to do once every approval was dropped, nothing is removed and the team can't switch:
    // no version is written (D-64).
    if (reconcile && reconcile.removals === 0 && dropped.length === (options.approve ?? []).length && !switching) return { recipients: [], dropped, withoutKey };

    const { suite } = core.ports;
    const nextKey = suite.randomBytes(suite.sizes.key);
    const currentKey = await core.teamKey(current.version);
    const written = current.version + 1;
    let hash: Uint8Array;
    try {
      const version = versionOp(core.ports, versionSuite, current, core.currentHash(), currentKey, nextKey, owners, recipients, signer);
      hash = version.hash;
      // Whatever the store answers from here, nothing is written below this version (review 076 B, 077 B).
      core.setWriteFloor(written);
      // One record, roster included: a rotation is never half done (§6.6 step 5, D-34).
      await commitTeam(core.ports.store, [version.op]);
    } finally {
      suite.wipe(nextKey, currentKey);
    }
    await core.reload();
    // The session must stand on the version it wrote: a server serving the chain below it would keep
    // this owner writing under the key a removed member holds (review 057 C).
    if (core.current().version < written) throw core.markUnverified(trustFailure("rollback"));
    // And on the record it wrote: a server that stored another record there, after acknowledging this
    // one, would have the call report a change that never happened (review 059 A).
    const stored = core.current().version === written ? core.currentHash() : (await core.chainFrom(written)).hashes.get(written);
    if (!stored || !suite.equal(stored, hash)) throw core.markUnverified(trustFailure("chain_conflict"));
    return { version: written, recipients: recipients.map((r) => r.accountId), dropped, withoutKey };
  }
}

/** The bundle with the highest keys version. */
function newestOwn(own: readonly MemberKeys[]): MemberKeys | undefined {
  return own.reduce<MemberKeys | undefined>((best, k) => (!best || k.memberKeysVersion > best.memberKeysVersion ? k : best), undefined);
}

function report(plan: ReconcilePlan, dryRun: boolean, rotatedTo: number | undefined): ReconcileReport {
  return {
    dryRun,
    ...(rotatedTo !== undefined ? { rotatedTo } : {}),
    removed: [...plan.remove],
    approvedRekeys: plan.approveRekeys.map((h) => h.accountId),
    needsHuman: [...plan.needsHuman],
  };
}
