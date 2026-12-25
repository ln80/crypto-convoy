// Loading a team's verified chain (§6.1 steps 1–2), shared by sessions and the vault's leave check.
import type { Anchor } from "../encoding/link.js";
import { trustFailure } from "../errors.js";
import { callPort, type AnchorStore, type RecordStore } from "../ports.js";
import { namesVersion, parseListedMemberKeys, parseMemberKeys, type MemberKeys } from "../records/member-keys.js";
import { checkPublicKeys } from "../records/member-keys-wrap.js";
import { parseTeamKeyVersion } from "../records/team-key-version.js";
import type { Suite } from "../suites/suite.js";
import { extendChain, verifyChain, type VerifiedChain } from "./chain.js";
import type { MemberBundle, UncheckedBundle } from "./context.js";

interface ChainPorts {
  readonly suite: Suite;
  readonly store: RecordStore;
  readonly anchors?: AnchorStore;
}

/** A team's verified chain, with the published member keys as listed after it, before any check. */
export interface LoadedTeam {
  readonly chain: VerifiedChain;
  readonly listed: readonly unknown[];
}

export async function loadChain(...args: Parameters<typeof loadTeam>): Promise<VerifiedChain> {
  return (await loadTeam(...args)).chain;
}

export async function loadTeam(
  ports: ChainPorts,
  accountId: string,
  teamId: string,
  bundles: readonly Pick<MemberBundle, "floor">[],
  extraRoots: readonly Anchor[] = [],
): Promise<LoadedTeam> {
  const local = ports.anchors ? await callPort(() => ports.anchors!.getAnchor(accountId, teamId)) : null;
  // The roots: the floor, which only the vault writes from a verified chain, and this device's anchor.
  // Nothing the server stores is a root (D-66). In the vault's context, its own anchor is a root too (D-54).
  const roots = [bundles[0]?.floor, local, ...extraRoots].filter((a): a is Anchor => a !== null && a !== undefined);
  return verifiedTeam(ports, teamId, roots);
}

/**
 * The chain from the lowest of `anchors` (version 1 with none), verified to contain them all
 * (§6.1 step 2). Throws `TRUST_FAILURE`.
 */
export async function verifiedChain(ports: ChainPorts, teamId: string, anchors: readonly Anchor[]): Promise<VerifiedChain> {
  return (await verifiedTeam(ports, teamId, anchors)).chain;
}

/** The same, with the listing it was checked against. */
export async function verifiedTeam(ports: ChainPorts, teamId: string, anchors: readonly Anchor[]): Promise<LoadedTeam> {
  // From the lowest anchor: what lies below it is pinned by hash and fetched only when needed (§6.1 step 2).
  const fromVersion = anchors.length > 0 ? Math.min(...anchors.map((a) => a.version)) : 1;
  const records = await fetchVersions(ports, teamId, fromVersion);
  // After the chain, never before or alongside it: every key a roster names was published before that version.
  const listed = await callPort(() => ports.store.list({ type: "member-keys", teamId }));
  // A record that fails its checks is left out: one bad record never stops the team (D-58).
  const memberKeys = parseListedMemberKeys(listed, { teamId });
  return { chain: verifyChain({ records, anchors, memberKeys }), listed };
}

/**
 * The published record of one account's keys version, from `listed`. Not listed exactly once: asked for
 * by its identity (§5.8, D-74). Either way the caller checks it against the keys it holds.
 */
export async function publishedKeys(
  ports: Pick<ChainPorts, "store">,
  id: { teamId: string; accountId: string; memberKeysVersion: number },
  listed: readonly unknown[],
): Promise<MemberKeys> {
  const matches = listed.filter((json) => namesVersion(json, id.accountId, id.memberKeysVersion));
  return parseMemberKeys(matches.length === 1 ? matches[0] : await callPort(() => ports.store.get({ type: "member-keys", ...id })), id);
}

/**
 * The opened bundles, each checked against its published record (§4.3). Throws `TRUST_FAILURE`
 * (`key_mismatch`); the caller, which owns the keys, wipes them on any failure.
 */
export async function checkedBundles(
  ports: Pick<ChainPorts, "store" | "suite">,
  accountId: string,
  teamId: string,
  bundles: readonly UncheckedBundle[],
  listed: readonly unknown[],
): Promise<MemberBundle[]> {
  const checked: MemberBundle[] = [];
  for (const bundle of bundles) {
    const { memberKeysVersion, pairs } = bundle;
    const published = await publishedKeys(ports, { teamId, accountId, memberKeysVersion }, listed);
    checkPublicKeys(ports.suite, { signingPublicKey: pairs.signing.publicKey, encryptionPublicKey: pairs.encryption.publicKey }, published);
    checked.push({ ...bundle, published });
  }
  return checked;
}

async function fetchVersions(ports: ChainPorts, teamId: string, fromVersion: number, toVersion?: number) {
  const query = { type: "team-key-version" as const, teamId, fromVersion, ...(toVersion !== undefined ? { toVersion } : {}) };
  const jsons = await callPort(() => ports.store.list(query));
  // Only the range asked: a store may return more (review 079 A). What is kept is parsed and checked as before.
  const inRange = (json: unknown) => {
    const version = (json as { version?: unknown } | null)?.version;
    return typeof version !== "number" || (version >= fromVersion && (toVersion === undefined || version <= toVersion));
  };
  return jsons.filter(inRange).map((json) => parseTeamKeyVersion(json, { teamId }));
}

/** The chain reaching down to `version`, fetching older records when needed (§6.2). Throws `TRUST_FAILURE`. */
export async function chainFrom(ports: ChainPorts, teamId: string, chain: VerifiedChain, version: number): Promise<VerifiedChain> {
  const first = chain.records[0]!.version;
  if (version >= first) return chain;
  const older = await fetchVersions(ports, teamId, Math.max(version, 1), first - 1);
  if (older[0]?.version !== Math.max(version, 1)) throw trustFailure("rollback");
  return extendChain(chain, older);
}
