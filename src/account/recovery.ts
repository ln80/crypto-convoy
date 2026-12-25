// The recovery phrase as the account's root: setting it up, proving re-keys, securing the account (§5.6, §5.10, §5.11).
import type { Anchor } from "../encoding/link.js";
import { assertLive } from "../blocks/live.js";
import { ConvoyError, isConvoyError, trustFailure } from "../errors.js";
import { checkId } from "../encoding/json.js";
import { verifiedChain } from "../team/load.js";
import { consecutiveVersions, namesVersion, parseMemberKeys } from "../records/member-keys.js";
import { parseMemberKem } from "../records/member-kem.js";
import { checkPublicKeys } from "../records/member-keys-wrap.js";
import { callPort } from "../ports.js";
import { openAccountKeyWrap, openRecoveryPublicKey } from "../records/account-key-wrap.js";
import type { KeyPair, Suite } from "../suites/suite.js";
import { utf8 } from "../internal/bytes.js";
import type { MemberBundle } from "../team/context.js";
import type { AccountPorts, OpenAccount } from "./context.js";
import { heldKeys, newMemberKeys, nextMemberKeysVersion, openBundles, openedWraps, recordVaultAnchor, vaultAnchorOf, type HeldKeys } from "./member-custody.js";
import { deriveRecoveryKeys } from "./recovery-key.js";
import { commit, readWrap } from "./unlock-methods.js";

/** Teams re-keyed by an account-wide operation, and those to retry with `rekey` (§5.6, §5.11). */
export interface RekeyReport {
  readonly rekeyed: readonly string[];
  readonly failed: readonly string[];
}

/**
 * Same words, whatever the spacing and case: the user types the phrase back (§5.10). Compared as
 * hashes in constant time, like any secret (review 049 I).
 */
export function samePhrase(suite: Suite, a: string, b: string): boolean {
  const words = (p: string) => suite.hash(utf8(p.normalize("NFKD").trim().toLowerCase().split(/\s+/).join(" ")));
  const [x, y] = [words(a), words(b)];
  const same = suite.equal(x, y);
  suite.wipe(x, y);
  return same;
}

/**
 * The recovery wrap at the account's current version: absent (recovery not set up, D-35), or present
 * with its public key, `null` when the record doesn't parse or its key can't be read, which a session
 * can cause: a mismatch, never a failure (D-56).
 */
export async function storedRecoveryKey(
  ports: AccountPorts,
  account: OpenAccount,
): Promise<{ present: boolean; parsed: boolean; key: Uint8Array | null }> {
  const read = await readWrap(ports, { accountId: account.accountId, accountKeyVersion: account.version, method: "recovery" });
  if (read.state === "absent") return { present: false, parsed: false, key: null };
  // A wrap that doesn't parse can't be checked against the phrase: a recovery setup with the PIN replaces it (D-58).
  if (read.state === "unreadable") return { present: true, parsed: false, key: null };
  try {
    return { present: true, parsed: true, key: openRecoveryPublicKey(read.wrap, account.key) };
  } catch (error) {
    // A wiped account key is no reason to read the recovery key as a mismatch (plan 040).
    if (unreadable(error)) {
      assertLive(ports.suite, account.key);
      return { present: true, parsed: true, key: null };
    }
    throw error;
  }
}

/** A record's own failure, as opposed to the store's: a record someone else wrote may cause it (D-56, D-58). */
const unreadable = (error: unknown) => isConvoyError(error) && !isConvoyError(error, "STORE_ERROR");

/**
 * The current phrase, checked by opening the recovery wrap's account key, never against the public
 * key the wrap names, which an account-key holder can rewrite (D-56): its recovery signing key, and
 * whether the wrap names another public key. Throws `RECOVERY_NOT_SET_UP`, `WRONG_CREDENTIAL`.
 * The caller wipes the secret key.
 */
export async function typedPhrase(ports: AccountPorts, account: OpenAccount, phrase: string): Promise<{ signing: KeyPair; mismatch: boolean }> {
  const { suite } = ports;
  const read = await readWrap(ports, { accountId: account.accountId, accountKeyVersion: account.version, method: "recovery" });
  if (read.state === "absent") throw new ConvoyError("RECOVERY_NOT_SET_UP");
  // One that doesn't parse can't be opened with the phrase (D-58).
  if (read.state === "unreadable") throw new ConvoyError("WRONG_CREDENTIAL");
  const { wrap } = read;
  const { recoveryKey, signing } = deriveRecoveryKeys(suite, account.accountId, phrase);
  try {
    let key: Uint8Array;
    try {
      key = openAccountKeyWrap(wrap, recoveryKey);
    } finally {
      suite.wipe(recoveryKey);
    }
    try {
      if (!suite.equal(key, account.key)) throw new ConvoyError("WRONG_CREDENTIAL");
    } finally {
      suite.wipe(key);
    }
    // A stored key that can't be read differs too: reported, never refused (D-56).
    let stored: Uint8Array | null = null;
    try {
      stored = openRecoveryPublicKey(wrap, account.key);
    } catch (error) {
      if (!unreadable(error)) throw error;
      assertLive(suite, account.key);
    }
    return { signing, mismatch: stored === null || !suite.equal(stored, signing.publicKey) };
  } catch (error) {
    suite.wipe(signing.secretKey);
    throw error;
  }
}

/** The recovery public key of a phrase the user typed, for keys a new phrase will prove (D-56). */
export function phrasePublicKey(ports: AccountPorts, accountId: string, phrase: string): Uint8Array {
  const { recoveryKey, signing } = deriveRecoveryKeys(ports.suite, accountId, phrase);
  ports.suite.wipe(recoveryKey, signing.secretKey);
  return signing.publicKey;
}

/** The recovery signing key of a phrase, unchecked: for a repair with no bundle to check it against (D-60). The caller wipes it. */
export function recoverySigningKey(ports: AccountPorts, accountId: string, phrase: string): KeyPair {
  const { recoveryKey, signing } = deriveRecoveryKeys(ports.suite, accountId, phrase);
  ports.suite.wipe(recoveryKey);
  return signing;
}

/** The teams the integration's product lists for the user, checked as ids, once each (D-60). Throws `MALFORMED_RECORD`. */
export function productTeams(teamIds: readonly string[] | undefined): string[] {
  if (teamIds === undefined) return [];
  if (!Array.isArray(teamIds)) throw new ConvoyError("MALFORMED_RECORD");
  return [...new Set(teamIds.map((teamId) => checkId(teamId)))];
}

/**
 * The recovery signing key of an old phrase a retry signs with, checked against the recovery keys
 * the team's bundles carry, against a typing mistake (D-49): another phrase is `WRONG_CREDENTIAL`.
 * The caller wipes the secret key.
 */
export function oldPhraseSigner(ports: AccountPorts, accountId: string, phrase: string, carried: readonly Uint8Array[]): KeyPair {
  const { recoveryKey, signing } = deriveRecoveryKeys(ports.suite, accountId, phrase);
  ports.suite.wipe(recoveryKey);
  if (!carried.some((key) => ports.suite.equal(signing.publicKey, key))) {
    ports.suite.wipe(signing.secretKey);
    throw new ConvoyError("WRONG_CREDENTIAL");
  }
  return signing;
}

/** The teams this account holds member keys for, at its current account key version. */
export async function accountTeams(ports: AccountPorts, account: OpenAccount): Promise<string[]> {
  // Only teams with a wrap that opens: a garbage wrap names no team of the account's (D-58).
  const teams = (await openedWraps(ports, account)).map(({ wrap }) => wrap.teamId);
  return [...new Set(teams)];
}

/**
 * New member keys in one team (§6.8), with a recovery signature when `signer` is given. Their floor
 * is the tip of a chain that contains every root the vault holds (the newest bundle's floor and its
 * own anchor), or, given `ownerAnchor`, that anchor alone (D-54); the tip becomes the vault's anchor.
 * Throws `NOT_GRANTED` without keys for the team, `TRUST_FAILURE` when the roots conflict or the
 * chain doesn't verify: nothing is written then.
 */
export async function rekeyTeam(
  ports: AccountPorts,
  account: OpenAccount,
  teamId: string,
  recoveryPublicKey: Uint8Array,
  signer?: KeyPair,
  ownerAnchor?: Anchor,
): Promise<void> {
  const bundles = await openBundles(ports, account, teamId);
  const [newest] = bundles;
  // With an owner's anchor, a team whose wraps are gone is re-keyed too: that anchor is the only root (D-59).
  if (!newest && !ownerAnchor) throw new ConvoyError("NOT_GRANTED");
  const vault = ownerAnchor ? null : await vaultAnchorOf(ports, account.accountId, teamId);
  const roots = ownerAnchor ? [ownerAnchor] : [newest!.floor, vault].filter((a): a is Anchor => a !== null && a !== undefined);
  const chain = await verifiedChain(ports, teamId, roots);
  const tip = chain.records.at(-1)!;
  const floor = { version: tip.version, hash: chain.hashes.get(tip.version)! };
  const options = { recoveryPublicKey, floor, teamSuite: tip.suite, ...(signer ? { recoverySigningSecretKey: signer.secretKey } : {}) };
  await commit(ports, newMemberKeys(ports, account, teamId, await nextMemberKeysVersion(ports, account, teamId), options).ops);
  await recordVaultAnchor(ports, account.accountId, teamId, floor, ownerAnchor !== undefined);
  // An owner's anchor replaces every root of this context, its local anchor included: the device it runs on opens the repaired chain (D-54).
  // In a split layout (no `anchors` here) the receiving context's anchor isn't replaced: clear it there and transfer again (D-54, review 073 G).
  // The store only advances (§12): replacing deletes first.
  if (ownerAnchor && ports.anchors) {
    const anchors = ports.anchors;
    await callPort(() => anchors.deleteAnchor(account.accountId, teamId));
    await callPort(() => anchors.setAnchor(account.accountId, teamId, floor));
  }
}

/**
 * Re-keys every team in its own write, reporting failures instead of stopping (§5.6, §5.11); `anchors`
 * from owners, by team (D-54). `missing` are teams the product lists with no wrap that opens: reported failed (D-60).
 */
export async function rekeyTeams(
  ports: AccountPorts,
  account: OpenAccount,
  teamIds: readonly string[],
  recoveryPublicKey: Uint8Array,
  signer?: KeyPair,
  anchors: ReadonlyMap<string, Anchor> = new Map(),
  missing: readonly string[] = [],
): Promise<RekeyReport> {
  const rekeyed: string[] = [];
  const failed: string[] = [...missing];
  for (const teamId of teamIds) {
    try {
      await rekeyTeam(ports, account, teamId, recoveryPublicKey, signer, anchors.get(teamId));
      rekeyed.push(teamId);
    } catch {
      // Reported by id only: the error may concern any record of that team (§9).
      failed.push(teamId);
    }
  }
  return { rekeyed, failed };
}

/** What `warnings()` knows of one team's keys. */
export interface TeamKeyState {
  readonly teamId: string;
  /**
   * Keys this vault didn't make: published above every bundle it holds, or keys that fail their checks,
   * which a withheld record causes too. A sign that someone holds the session (D-43, D-58, TH-37).
   */
  readonly foreign: boolean;
  /** The recovery key the newest held keys carry; `null` when the keys fail their checks. */
  readonly recoveryPublicKey: Uint8Array | null;
}

/**
 * The state of each team's keys, from one listing of the wraps and one of each team's published keys
 * (plan 046). For `warnings()` only: an operation that writes reads again.
 *
 * A re-key publishes its keys and their wrap in one batch, so one that lands between the two listings
 * looks foreign. If any team shows newer keys, the wraps are listed once more, after the published
 * keys: every honest version among those then has its wrap. Each team is judged once, on the last listing.
 */
export async function teamKeyStates(ports: AccountPorts, account: OpenAccount): Promise<TeamKeyState[]> {
  const { accountId } = account;
  let teams = await heldKeys(ports, account);
  const published = new Map<string, unknown[]>();
  for (const teamId of teams.keys()) {
    published.set(teamId, await callPort(() => ports.store.list({ type: "member-keys", teamId, accountId })));
  }
  if ([...teams].some(([teamId, held]) => newerPublished(accountId, held, published.get(teamId)!))) teams = await heldKeys(ports, account);
  const states: TeamKeyState[] = [];
  for (const [teamId, listed] of published) {
    const held = teams.get(teamId);
    // No wrap left: the account left the team or rotated meanwhile. Withheld wraps hide the team here as in the first listing (D-60).
    if (!held) continue;
    const recoveryPublicKey = await carriedRecoveryKey(ports, accountId, teamId, held, listed);
    const foreign = recoveryPublicKey === null || newerPublished(accountId, held, listed) || (await foreignKem(ports, accountId, teamId, held[0]!));
    states.push({ teamId, foreign, recoveryPublicKey });
  }
  return states;
}

/**
 * Whether versions above the newest held bundle are published, within the account's consecutive
 * history: what this vault didn't make, garbled records included (D-58). A record listed above that
 * history is left out, as everywhere else, so a re-key clears the warning (review 055 E).
 */
function newerPublished(accountId: string, held: readonly HeldKeys[], listed: readonly unknown[]): boolean {
  return (consecutiveVersions(listed).get(accountId) ?? 0) > held[0]!.memberKeysVersion;
}

/**
 * Whether another post-quantum key than the vault's is published for its newest keys (§15.2): a
 * session thief's junk, which stops the team's switch until new keys replace them. None published,
 * or one in a suite this version doesn't know, says nothing.
 */
async function foreignKem(ports: AccountPorts, accountId: string, teamId: string, newest: HeldKeys): Promise<boolean> {
  const { kemPublicKey, memberKeysVersion } = newest;
  if (!kemPublicKey) return false;
  const listed = await callPort(() => ports.store.list({ type: "member-kem", teamId, accountId }));
  return listed
    .filter((json) => namesVersion(json, accountId, memberKeysVersion))
    .some((json) => {
      try {
        return !ports.suite.equal(parseMemberKem(json, { teamId, accountId, ...newest }).kemPublicKey, kemPublicKey);
      } catch (error) {
        if (!isConvoyError(error)) throw error;
        return error.code !== "UNSUPPORTED_VERSION";
      }
    });
}

/**
 * The recovery key a team's newest held keys carry, once every held version matches its published
 * record; `null` when one fails: that team alone fails (D-58).
 */
async function carriedRecoveryKey(ports: AccountPorts, accountId: string, teamId: string, held: readonly HeldKeys[], listed: readonly unknown[]): Promise<Uint8Array | null> {
  const { store, suite } = ports;
  try {
    // One wrap per version, as in `openBundles` (review 059 D).
    if (held.some((h, i) => i > 0 && h.memberKeysVersion === held[i - 1]!.memberKeysVersion)) throw trustFailure("key_mismatch");
    let newest: Uint8Array | null = null;
    for (const keys of held) {
      const { memberKeysVersion } = keys;
      const matches = listed.filter((json) => namesVersion(json, accountId, memberKeysVersion));
      // Not listed exactly once: asked for by its identity. Either answer must match the held keys.
      const json = matches.length === 1 ? matches[0] : await callPort(() => store.get({ type: "member-keys", teamId, accountId, memberKeysVersion }));
      const record = parseMemberKeys(json, { teamId, accountId, memberKeysVersion });
      checkPublicKeys(suite, keys, record);
      newest ??= record.recoveryPublicKey;
    }
    return newest;
  } catch (error) {
    if (unreadable(error)) return null;
    throw error;
  }
}

/** Teams whose newest member keys don't carry the current recovery key: they need a re-key (§5.6). */
export async function teamsWithOldRecoveryKey(ports: AccountPorts, account: OpenAccount, recoveryPublicKey: Uint8Array): Promise<string[]> {
  const stale: string[] = [];
  for (const teamId of await accountTeams(ports, account)) {
    const bundles = await teamBundles(ports, account, teamId);
    // A team whose bundles fail is listed, so its re-key is tried and reported failed (D-58).
    const newest = bundles?.[0];
    if (!bundles || (newest && !ports.suite.equal(newest.published.recoveryPublicKey, recoveryPublicKey))) stale.push(teamId);
  }
  return stale;
}

/** A team's bundles, or null when they fail their checks: across the account's teams, that team alone fails (D-58). */
async function teamBundles(ports: AccountPorts, account: OpenAccount, teamId: string): Promise<MemberBundle[] | null> {
  try {
    return await openBundles(ports, account, teamId);
  } catch (error) {
    if (unreadable(error)) return null;
    throw error;
  }
}
