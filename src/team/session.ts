// The team session (§6, §9): one team's keys, never the account key (D-03, SP-02). Owner
// operations live on `TeamOwner` (§6.5–§6.9), reached through `owner()`.
import { encodeAnchor, encodeLinkKey, encodeShareSecret, type Anchor } from "../encoding/link.js";
import { ConvoyError, isConvoyError } from "../errors.js";
import { callPort, type WireRecord } from "../ports.js";
import { openPreviousKey, type TeamKeyVersion } from "../records/team-key-version.js";
import { fetchInbox, openSubmissionRecord, storeInbox } from "../content/inbox.js";
import { openInboxKey } from "../records/inbox.js";
import { newItemDraft, openedItem, type ItemDraft } from "../content/items.js";
import type { OpenedItem, OpenedSubmission } from "../content/opened.js";
import { itemToJson, openItemKey, parseItem, sealItem, type Item } from "../records/item.js";
import { createShare, shareSecret, shareToJson } from "../records/share.js";
import { advanceAnchor } from "./anchors.js";
import { chainFrom, loadChain } from "./load.js";
import { extendChain, isOwner, type MemberChange, type OwnerChange, type VerifiedChain } from "./chain.js";
import { commitTeam, type MemberBundle, type TeamPorts } from "./context.js";
import { holdersOf, openOwnAccess, type Holder, type OwnAccess } from "./access.js";
import { TeamOwner } from "./owner.js";
import type { Signer } from "./rotation.js";
import type { MemberKeys } from "../records/member-keys.js";
import { checkId } from "../encoding/json.js";

/** What this account can do in the team (§9). */
export type AccessState = "not-joined" | "pending" | "ready" | "unverified";

/** A member holding the current version, and who gave it to them (SP-15). */
export interface Member {
  readonly accountId: string;
  readonly memberKeysVersion: number;
  readonly grantedBy: string;
}

/** Library-only access to a session's keys, chain and ports, for `TeamOwner` and tests. Never exported from the package entry (D-15). */
export interface SessionInternals {
  readonly ports: TeamPorts;
  readonly teamId: string;
  readonly accountId: string;
  /** A copy of a team key, for the caller to wipe (review 067 B). */
  teamKey(version: number): Promise<Uint8Array>;
  writeVersion(): number;
  current(): TeamKeyVersion;
  currentHash(): Uint8Array;
  /** The verified chain reaching down to `version`. Throws `TRUST_FAILURE`. */
  chainFrom(version: number): Promise<VerifiedChain>;
  holdersOf(version: number): Promise<Holder[]>;
  /** The caller's owner keys for the current version. Throws `NOT_GRANTED`, `NOT_AN_OWNER`. */
  ownerSigner(): Signer;
  /** The published keys of the bundles this session holds, each checked against its record (§4.3). */
  ownKeys(): readonly MemberKeys[];
  /** Runs `run`; a `TRUST_FAILURE` makes the session `unverified` (§9). */
  guard<T>(run: () => Promise<T>): Promise<T>;
  markUnverified(error: ConvoyError): ConvoyError;
  /** Reloads and verifies the team after a write (§6.1). */
  reload(): Promise<void>;
  /** Reloads first when this device's anchor is above the session's version: another context saw newer state (§7.1). */
  catchUp(options?: { rotation?: boolean }): Promise<void>;
  /** Before a rotation sends version `version`: no write goes below it while the session is open (§6.6 step 6). */
  setWriteFloor(version: number): void;
  /**
   * The vault, after its open recorded `anchor` (a tip this session verified) as its anchor and floor:
   * later reloads start there, not at the floor the session was opened with (§5.8, review 079 D).
   */
  raiseRoots(anchor: Anchor): void;
}

const INTERNALS = new WeakMap<TeamSession, SessionInternals>();

export function sessionInternals(session: TeamSession): SessionInternals {
  return INTERNALS.get(session)!;
}

export class TeamSession {
  readonly teamId: string;
  readonly accountId: string;
  readonly #ports: TeamPorts;
  #bundles: readonly MemberBundle[];
  /** Roots the opener adds: in the vault's context, the vault's own anchor (D-54). */
  #extraRoots: readonly Anchor[];
  #state: AccessState = "not-joined";
  /**
   * The version a rotation this session sent would make current, whatever the store answered: writes
   * and rotations below it reload, then refuse (§6.6 step 6, review 076 B, 077 B). Memory only.
   */
  #writeFloor = 0;
  #closed = false;
  #failure: ConvoyError | undefined;
  #chain: VerifiedChain | undefined;
  #own: OwnAccess | undefined;
  #keys = new Map<number, Uint8Array>();
  #ownerChanges: OwnerChange[] = [];
  #memberChanges: MemberChange[] = [];

  private constructor(ports: TeamPorts, accountId: string, teamId: string, bundles: readonly MemberBundle[], extraRoots: readonly Anchor[] = []) {
    this.#ports = ports;
    this.accountId = accountId;
    this.teamId = teamId;
    this.#bundles = bundles;
    this.#extraRoots = extraRoots;
    INTERNALS.set(this, {
      ports,
      teamId,
      accountId,
      teamKey: (v) => this.#teamKey(v),
      writeVersion: () => this.#writeVersion(),
      current: () => this.#requireChain().records.at(-1)!,
      currentHash: () => this.#requireChain().hashes.get(this.currentVersion)!,
      chainFrom: (v) => this.#chainFrom(v),
      holdersOf: (v) => this.#holdersOf(v),
      ownerSigner: () => this.#ownerSigner(),
      ownKeys: () => this.#bundles.map((b) => b.published),
      guard: (run) => this.#guard(run),
      catchUp: (options) => this.#catchUp(options),
      markUnverified: (error) => this.#markUnverified(error),
      reload: () => this.#load(),
      raiseRoots: (anchor) => {
        const chain = this.#chain;
        // Only a version this session verified, so every earlier root is pinned below it.
        if (!chain || !chain.hashes.get(anchor.version) || !this.#ports.suite.equal(chain.hashes.get(anchor.version)!, anchor.hash)) return;
        this.#bundles = this.#bundles.map((b, i) => (i === 0 ? { ...b, floor: anchor } : b));
        this.#extraRoots = [anchor];
      },
      setWriteFloor: (version) => {
        if (version > this.#writeFloor) this.#writeFloor = version;
      },
    });
  }

  /** @internal Built by the vault, which hands over only this team's keys (§5.8). */
  static async open(ports: TeamPorts, accountId: string, teamId: string, bundles: readonly MemberBundle[], extraRoots: readonly Anchor[] = [], chain?: VerifiedChain) {
    const session = new TeamSession(ports, accountId, teamId, bundles, extraRoots);
    // `chain`: just verified by the opener from these same roots (§5.8, D-74); every reload downloads it again.
    await session.#load(chain);
    return session;
  }

  /** @internal A session for a team whose member keys failed a trust check while opening. */
  static failed(ports: TeamPorts, accountId: string, teamId: string, failure: ConvoyError): TeamSession {
    const session = new TeamSession(ports, accountId, teamId, []);
    session.#markUnverified(failure);
    return session;
  }

  get state(): AccessState {
    return this.#state;
  }

  /** The trust failure that made the session `unverified`, if any. */
  get failure(): ConvoyError | undefined {
    return this.#failure;
  }

  /** The newest verified team key version (0 before any is known). */
  get currentVersion(): number {
    return this.#current?.version ?? 0;
  }

  /** Owner list changes since this device or context last verified the team (SP-15, D-57). */
  get ownerChanges(): readonly OwnerChange[] {
    return this.#ownerChanges;
  }

  /** Roster changes since this device or context last verified the team: who was added, removed or re-keyed, and by whom (SP-15, D-44, D-57). */
  get memberChanges(): readonly MemberChange[] {
    return this.#memberChanges;
  }

  /** The owners of the current version. */
  owners(): string[] {
    return this.#requireChain().records.at(-1)!.owners.map((o) => o.accountId);
  }

  /**
   * The current version's bare anchor: for anchor codes and owners' repair anchors (§6.4, §6.8). Invite
   * links carry `owner().createInvite()` (D-68). Catches up to this context's anchor first, as writes
   * do, so it is never below a version this device verified (review 061 D). Throws `TRUST_FAILURE`.
   */
  async inviteAnchor(): Promise<string> {
    this.#requireChain();
    await this.#catchUp();
    const chain = this.#requireChain();
    const version = this.currentVersion;
    return encodeAnchor({ version, hash: chain.hashes.get(version)! });
  }

  /** Holders of the current version (its roster), each with who signed it (§6.5, SP-15). Throws `TRUST_FAILURE`. */
  async members(): Promise<Member[]> {
    const holders = await this.#currentHolders();
    return holders.map((h) => ({ accountId: h.accountId, memberKeysVersion: h.memberKeysVersion, grantedBy: h.signer.accountId }));
  }

  /**
   * Owner operations for this team (§6.5–§6.9): overview, `reconcile`, approvals, removals,
   * owner changes, invites. Throws `NOT_GRANTED` (no current access), `NOT_AN_OWNER`.
   */
  owner(): TeamOwner {
    this.#ownerSigner();
    return new TeamOwner(INTERNALS.get(this)!);
  }

  /**
   * Starts an item (§7.1, D-27): add parts, store their ciphertext yourself, then `seal(itemId)`
   * stores the `item` record at the version current then, retrying once if an owner rotated
   * meanwhile. Throws `NOT_GRANTED`; `seal` throws `NOT_GRANTED` or `STALE_VERSION` (id used).
   */
  beginItem(): ItemDraft {
    this.#writeVersion();
    return newItemDraft(this.#ports, (itemKey, manifest, sent, itemId) => {
      checkId(itemId);
      return this.#atCurrentVersion(async (version) => {
        const record = await this.#withTeamKey(version, (teamKey) =>
          sealItem(
            this.#ports.suite,
            { teamId: this.teamId, itemId, teamKeyVersion: version, createdBy: this.accountId, createdAt: this.#ports.clock.now() },
            teamKey,
            itemKey,
            manifest,
          ),
        );
        // From here the store may keep it, whatever it answers: the draft is bound to this id.
        sent();
        await commitTeam(this.#ports.store, [{ op: "create", key: { type: "item", teamId: this.teamId, itemId }, record: itemToJson(record) }]);
      });
    });
  }

  /**
   * Opens an item's key record from the key store (§7.2); parts are then opened on demand with
   * the ciphertext you fetch. Throws `NOT_GRANTED`, `DECRYPTION_FAILED`, `STORE_ERROR` (no record).
   */
  async openItem(itemId: string): Promise<OpenedItem> {
    const record = await this.#fetchItem(itemId);
    return openedItem(this.#ports, record, await this.#itemKey(record));
  }

  /**
   * Creates a link share of an item, or shows its link again (§7.3, D-71): the same ids give the
   * same `linkKey`, for the link's fragment. Store `shareRecord` with the share and serve it only
   * while the share is active; destroy it to end this link alone. Writes nothing. Never use a
   * `shareId` again: its old link would work again. Throws `NOT_GRANTED`, `DECRYPTION_FAILED`,
   * `STORE_ERROR` (no item record), `TRUST_FAILURE`, `MALFORMED_RECORD`, `UNSUPPORTED_VERSION`.
   */
  async shareItem(itemId: string, shareId: string): Promise<{ linkKey: string; shareRecord: WireRecord }> {
    checkId(shareId);
    const item = await this.#fetchItem(itemId);
    const { suite } = this.#ports;
    const ids = { teamId: this.teamId, itemId, shareId };
    // No await while a key is held: everything is derived from one copy of the team key (review 090 D).
    return this.#withTeamKey(
      item.teamKeyVersion,
      (teamKey) => {
        const itemKey = openItemKey(item, teamKey);
        let secret: Uint8Array | undefined;
        try {
          // The item's suite, not the current one: the link stays the same after a suite change (review 092 A).
          secret = shareSecret(item.suite, teamKey, ids);
          return { linkKey: encodeShareSecret(secret), shareRecord: shareToJson(createShare(suite, ids, secret, itemKey, item)) };
        } finally {
          if (secret) suite.wipe(secret);
          suite.wipe(itemKey);
        }
      },
      true,
    );
  }

  /**
   * The item's own key, for a link's fragment (§7.3): the same in every such link, so none can be
   * ended on its own. Whoever holds the link can read the item (TH-23). It stays available, and
   * `openSharedItem` reads its links for as long as the items exist.
   * @deprecated For new links, use `shareItem` (D-71).
   */
  async shareLinkKey(itemId: string): Promise<string> {
    const key = await this.#itemKey(await this.#fetchItem(itemId));
    try {
      return encodeLinkKey(key);
    } finally {
      this.#ports.suite.wipe(key);
    }
  }

  /** Creates an inbox at the current version, retrying once if it moved; the link key goes in the inbox link's fragment (§7.4). */
  async createInbox(inboxId: string): Promise<{ linkKey: string }> {
    checkId(inboxId);
    return this.#atCurrentVersion(async (version) =>
      this.#withTeamKey(version, (teamKey) =>
        storeInbox(this.#ports, this.#ports.store, { teamId: this.teamId, inboxId, teamKeyVersion: version, createdBy: this.accountId }, teamKey),
      ),
    );
  }

  /**
   * The link key of an inbox created before, to show its link again (§7.4, D-67): the stored
   * `inbox` record's public key, after the checks a member runs before opening a submission
   * (§7.6 step 1). The server alone can't choose it; a holder of a team key version with the
   * server can, even for an inbox made after their removal (TH-50). Throws `NOT_GRANTED` (a
   * version this session doesn't hold), `STORE_ERROR` (no record), `DECRYPTION_FAILED`,
   * `TRUST_FAILURE` (`context_mismatch`, `key_mismatch`).
   */
  async inboxLinkKey(inboxId: string): Promise<string> {
    const inbox = await fetchInbox(this.#ports.store, this.teamId, inboxId);
    const opened = await this.#withTeamKey(inbox.teamKeyVersion, (teamKey) => openInboxKey(inbox, teamKey), true);
    this.#ports.suite.wipe(opened.secretKey);
    return encodeLinkKey(inbox.publicKey);
  }

  /**
   * A new key pair under the current version, with a new link (§7.4, D-20). Ends a removed
   * member's access to new submissions once the integration retires `inboxId`'s link; a link
   * rebuilt with `inboxLinkKey` stays exposed to them together with the server (TH-50).
   */
  async replaceInbox(inboxId: string, newInboxId: string): Promise<{ linkKey: string }> {
    checkId(newInboxId);
    await fetchInbox(this.#ports.store, this.teamId, inboxId);
    return this.createInbox(newInboxId);
  }

  /**
   * Opens a submission record the integration stored (§7.6); parts are then opened on demand.
   * Throws `NOT_GRANTED`, `DECRYPTION_FAILED`, `TRUST_FAILURE` (`context_mismatch`, `key_mismatch`).
   */
  async openSubmission(inboxId: string, submissionId: string, submissionRecord: unknown): Promise<OpenedSubmission> {
    const inbox = await fetchInbox(this.#ports.store, this.teamId, inboxId);
    return this.#withTeamKey(inbox.teamKeyVersion, (teamKey) => openSubmissionRecord(this.#ports, inbox, teamKey, submissionId, submissionRecord), true);
  }

  async #fetchItem(itemId: string): Promise<Item> {
    // A caller's bad id is `MALFORMED_RECORD`, before the store is asked (§9, review 073 G).
    checkId(itemId);
    const json = await callPort(() => this.#ports.store.get({ type: "item", teamId: this.teamId, itemId }));
    if (json === null || json === undefined) throw new ConvoyError("STORE_ERROR");
    return parseItem(json, { teamId: this.teamId, itemId });
  }

  async #itemKey(record: Item): Promise<Uint8Array> {
    return this.#withTeamKey(record.teamKeyVersion, (teamKey) => openItemKey(record, teamKey), true);
  }

  /**
   * A copy of the key of `version`, opened through the chain from the version held (§6.2), for the
   * caller to wipe: `close()` and every reload wipe the cache, and a call awaiting would otherwise
   * write under the wiped key (review 067 B). Throws `NOT_GRANTED` above it.
   */
  async #teamKey(version: number, read = false): Promise<Uint8Array> {
    this.#requireUsable();
    const own = this.#own;
    if (!own || version > own.teamKeyVersion || version < 1) throw new ConvoyError("NOT_GRANTED");
    // The chain this call extended, not the session's: a reload meanwhile replaces that one with a
    // chain that may not reach `version` (review 076 E).
    const chain = await this.#guard(() => this.#chainFrom(version));
    // A reload meanwhile moved this session's access: a read looks once more from it, never a write,
    // which keeps failing closed rather than land below a version the session verified (review 076 E, 077 C).
    if (read && this.#own !== own) return this.#teamKey(version);
    // Forgotten meanwhile (a reload, `close()`): nothing to open from, and nothing is written.
    if (!this.#keys.has(own.teamKeyVersion)) throw new ConvoyError("DECRYPTION_FAILED");
    for (let k = own.teamKeyVersion; k > version; k--) {
      const record = chain.records.find((r) => r.version === k)!;
      if (!this.#keys.has(k - 1)) this.#keys.set(k - 1, openPreviousKey(record, this.#keys.get(k)!));
    }
    const key = this.#keys.get(version);
    // Closed meanwhile: nothing to copy, and nothing is written.
    if (!key) throw new ConvoyError("DECRYPTION_FAILED");
    return key.slice();
  }

  /** Runs `use` with a copy of the key of `version`, wiped after. */
  async #withTeamKey<T>(version: number, use: (key: Uint8Array) => T | Promise<T>, read = false): Promise<T> {
    const key = await this.#teamKey(version, read);
    try {
      return await use(key);
    } finally {
      this.#ports.suite.wipe(key);
    }
  }

  /**
   * Runs a write at the current version. If the server refuses it and the version moved (an owner
   * rotated, D-37), reloads and writes once more at the new one; otherwise the refusal stands
   * (§7.1, §7.4). Throws `NOT_GRANTED`, `STALE_VERSION`.
   */
  async #atCurrentVersion<T>(write: (version: number) => Promise<T>): Promise<T> {
    this.#writeVersion();
    await this.#catchUp();
    const version = this.#writeVersion();
    try {
      return await write(version);
    } catch (error) {
      if (!isConvoyError(error, "STALE_VERSION")) throw error;
      await this.#load();
      if (this.currentVersion === version) throw error;
      this.#requireFloor();
      return write(this.#writeVersion());
    }
  }

  /**
   * Never writes below this device's anchor: another context of the device may have verified a newer
   * version, and the server may accept a stale write (review 059 B). Reloads, which verifies the chain
   * from that anchor too (§6.1), so the session then stands at or above it, or is `unverified`.
   */
  async #catchUp(options: { rotation?: boolean } = {}): Promise<void> {
    const anchor = await callPort(() => this.#ports.anchors.getAnchor(this.accountId, this.teamId));
    if ((anchor && anchor.version > this.currentVersion) || this.currentVersion < this.#writeFloor) await this.#load();
    // A rotation may still be built below the floor: it is the owner retrying the one that failed, and
    // writes no content under the older key (§6.6 step 6).
    if (!options.rotation) this.#requireFloor();
  }

  /** Below the version a rotation of this session sent: nothing is written (§6.6 step 6). */
  #requireFloor(): void {
    if (this.currentVersion < this.#writeFloor) throw new ConvoyError("STALE_VERSION");
  }

  /** Writes need the current version (§7.1). Throws `NOT_GRANTED`. */
  #writeVersion(): number {
    this.#requireUsable();
    if (this.#state !== "ready") throw new ConvoyError("NOT_GRANTED");
    return this.currentVersion;
  }

  /** Forgets this team's team keys (best effort); its member keys stay until the session is dropped (D-21). Every later call throws (review 069 C). */
  close(): void {
    this.#closed = true;
    this.#forgetKeys();
  }

  #forgetKeys(): void {
    for (const key of this.#keys.values()) this.#ports.suite.wipe(key);
    this.#keys.clear();
  }

  get #current(): TeamKeyVersion | undefined {
    return this.#chain?.records.at(-1);
  }

  async #load(verified?: VerifiedChain): Promise<void> {
    if (this.#bundles.length === 0) {
      this.#state = "not-joined";
      return;
    }
    try {
      await this.#verify(verified);
    } catch (error) {
      if (!isConvoyError(error, "TRUST_FAILURE")) throw error;
      this.#markUnverified(error);
    }
  }

  async #verify(verified?: VerifiedChain): Promise<void> {
    const chain = this.#keepOlder(verified ?? (await loadChain(this.#ports, this.accountId, this.teamId, this.#bundles, this.#extraRoots)));
    const own = await openOwnAccess(this.#ports, this.accountId, chain, (v) => chainFrom(this.#ports, this.teamId, chain, v), this.#bundles);

    this.#chain = own?.chain ?? chain;
    // Added to what the session holds: a reload never drops reports not yet read (D-57).
    const known = new Set(this.#ownerChanges.map((c) => c.version));
    this.#ownerChanges.push(...chain.ownerChanges.filter((c) => !known.has(c.version)));
    const knownMembers = new Set(this.#memberChanges.map((c) => c.version));
    this.#memberChanges.push(...chain.memberChanges.filter((c) => !knownMembers.has(c.version)));
    this.#forgetKeys();
    this.#own = own ?? undefined;
    if (own) this.#keys.set(own.teamKeyVersion, own.teamKey);
    this.#state = own && own.teamKeyVersion === this.currentVersion ? "ready" : "pending";
    await advanceAnchor(this.#ports, this.accountId, this.teamId, chain);
  }

  /**
   * The older records this session already verified, below the reloaded chain: kept when the reloaded
   * chain starts on a record the session holds, with the same hash, so they are pinned by that link and
   * never a root (§6.2, review 079). A repair that replaced the roots keeps nothing.
   */
  #keepOlder(chain: VerifiedChain): VerifiedChain {
    const held = this.#chain;
    const first = chain.records[0];
    if (!held || !first || held.records[0]!.version >= first.version) return chain;
    const hash = held.hashes.get(first.version);
    if (!hash || !this.#ports.suite.equal(hash, chain.hashes.get(first.version)!)) return chain;
    return extendChain(chain, held.records.filter((r) => r.version < first.version));
  }

  #markUnverified(error: ConvoyError): ConvoyError {
    // Sticky for the session: tampering or a bug, never retried automatically (§9).
    this.#state = "unverified";
    this.#failure = error;
    this.#forgetKeys();
    return error;
  }

  #requireUsable() {
    // A programming error, as a locked vault's: a closed session never refills its keys (review 069 C).
    if (this.#closed) throw new Error("crypto-convoy: the session is closed");
    if (this.#state === "unverified") throw this.#failure!;
  }

  #requireChain(): VerifiedChain {
    this.#requireUsable();
    if (!this.#chain) throw new ConvoyError("NOT_GRANTED");
    return this.#chain;
  }

  /** The caller's keys listed among the current owners; their own access must be current. */
  #ownerSigner(): Signer {
    this.#writeVersion();
    const current = this.#current!;
    for (const bundle of this.#bundles) {
      const ref = { accountId: this.accountId, signingPublicKey: bundle.pairs.signing.publicKey };
      if (isOwner(current, ref)) return { ref, secretKey: bundle.pairs.signing.secretKey };
    }
    throw new ConvoyError("NOT_AN_OWNER");
  }

  /** The verified chain reaching down to `version` (older records are fetched on demand). Throws `TRUST_FAILURE`. */
  async #chainFrom(version: number): Promise<VerifiedChain> {
    const base = this.#requireChain();
    const chain = await chainFrom(this.#ports, this.teamId, base, version);
    // Kept only if no reload replaced the chain meanwhile: a stale extension would otherwise put the
    // session's chain below its own access (review 076 E).
    if (this.#chain === base) this.#chain = chain;
    return chain;
  }

  async #guard<T>(run: () => Promise<T>): Promise<T> {
    try {
      return await run();
    } catch (error) {
      if (isConvoyError(error, "TRUST_FAILURE")) this.#markUnverified(error);
      throw error;
    }
  }

  /** Who holds `version`: its roster (D-37). Throws `TRUST_FAILURE`. */
  async #holdersOf(version: number): Promise<Holder[]> {
    return this.#guard(async () => {
      // The chain this call extended: a reload meanwhile keeps its own, which may not reach `version` (review 078 A).
      const chain = await this.#chainFrom(version);
      return holdersOf(chain.records.find((r) => r.version === version)!);
    });
  }

  #currentHolders(): Promise<Holder[]> {
    return this.#holdersOf(this.currentVersion);
  }
}
