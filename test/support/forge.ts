// Records an attacker could build: with stolen or own keys, outside the library's checks.
import { openBundles } from "../../src/account/member-custody.js";
import { vaultInternals, type Vault } from "../../src/account/vault.js";
import { createMemberKeys, keysHash, memberKeysToJson, type MemberKeys } from "../../src/records/member-keys.js";
import { bundleKeyPairs, generateBundle } from "../../src/records/member-keys-wrap.js";
import {
  createTeamKeyVersion,
  openRosterEntry,
  parseTeamKeyVersion,
  recordHash,
  rosterEntryOf,
  teamKeyVersionToJson,
} from "../../src/records/team-key-version.js";
import type { RecordStore, WriteOp } from "../../src/ports.js";
import { createMemberKem, deriveKemKeyPair, memberKemToJson } from "../../src/records/member-kem.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { POST_QUANTUM_SUITE } from "../../src/suites/registry.js";
import { lib } from "../../src/suites/cc1/sodium.js";
import type { KeyPair, Suite } from "../../src/suites/suite.js";
import type { MemberBundle } from "../../src/team/context.js";

/** Keys a member holds (AS-07): their newest bundle for the team. */
export async function bundleOf(vault: Vault, teamId = "team-1"): Promise<MemberBundle> {
  return (await openBundles(vaultInternals(vault).ports, vaultInternals(vault).account(), teamId))[0]!;
}

/** Fresh keys with no member keys record behind them. */
export function strangerKeys() {
  return bundleKeyPairs(cc1, generateBundle(cc1));
}

type Pairs = MemberBundle["pairs"];

/** Someone's keys as a forged record names them: `published` gives the exact keys hash, else the hash of keys with a random recovery key. */
type Named = { accountId: string; keys: Pairs; memberKeysVersion?: number; published?: MemberKeys };

/** The public key a roster of `suite` seals to for these keys (§15.3). */
function sealKey(suite: Suite, teamId: string, { accountId, keys, published, memberKeysVersion = 1 }: Named): Uint8Array {
  if (!suite.kem) return keys.encryption.publicKey;
  return deriveKemKeyPair(suite, { teamId, accountId, memberKeysVersion: published?.memberKeysVersion ?? memberKeysVersion }, keys.signing.secretKey).publicKey;
}

function hashOf(teamId: string, who: Named): Uint8Array {
  return keysHash(
    who.published ?? {
      suite: cc1,
      teamId,
      accountId: who.accountId,
      memberKeysVersion: who.memberKeysVersion ?? 1,
      signingPublicKey: who.keys.signing.publicKey,
      encryptionPublicKey: who.keys.encryption.publicKey,
      recoveryPublicKey: cc1.signingKeyPair(cc1.randomBytes(32)).publicKey,
    },
  );
}

export async function versionRecord(store: RecordStore, teamId: string, version: number) {
  return parseTeamKeyVersion(await store.get({ type: "team-key-version", teamId, version }), { teamId });
}

/** A version record signed with `signer` keys, chained after the served record `version − 1`. */
export async function forgeVersion(
  store: RecordStore,
  input: { teamId?: string; version: number; owners: Named[]; signer: Named; roster?: Named[]; suite?: Suite },
) {
  const teamId = input.teamId ?? "team-1";
  const previous = await versionRecord(store, teamId, input.version - 1);
  // In the team's own suite by default: a cc1 version after a switch is refused for that alone (§15.3).
  const suite = input.suite ?? previous.suite;
  const record = createTeamKeyVersion(suite, {
    teamId,
    version: input.version,
    prevHash: recordHash(previous),
    owners: input.owners.map((o) => ({ accountId: o.accountId, signingPublicKey: o.keys.signing.publicKey })),
    // By default the owners and the signer hold the version, as §4.5 rule 5 asks.
    roster: (input.roster ?? [...input.owners, ...(input.owners.some((o) => o.accountId === input.signer.accountId) ? [] : [input.signer])]).map(
      (who) => ({
        accountId: who.accountId,
        memberKeysVersion: who.published?.memberKeysVersion ?? who.memberKeysVersion ?? 1,
        keysHash: hashOf(teamId, who),
        encryptionPublicKey: sealKey(suite, teamId, who),
      }),
    ),
    createdAt: 1,
    signer: { accountId: input.signer.accountId, signingPublicKey: input.signer.keys.signing.publicKey },
    signerSecretKey: input.signer.keys.signing.secretKey,
    teamKey: cc1.randomBytes(32),
    previousKey: cc1.randomBytes(32),
  });
  return teamKeyVersionToJson(record);
}

/**
 * A whole forged team, as a malicious server shows it to a device with no anchor (TH-04): a
 * version 1 signed by `owner` and rostering `roster`, with a team key the server holds.
 */
export function forgeFirstVersion(input: { teamId?: string; owner: Named; roster: Named[] }) {
  const teamId = input.teamId ?? "team-1";
  const record = createTeamKeyVersion(cc1, {
    teamId,
    version: 1,
    prevHash: new Uint8Array(32),
    owners: [{ accountId: input.owner.accountId, signingPublicKey: input.owner.keys.signing.publicKey }],
    roster: input.roster.map((who) => ({
      accountId: who.accountId,
      memberKeysVersion: who.published?.memberKeysVersion ?? who.memberKeysVersion ?? 1,
      keysHash: hashOf(teamId, who),
      encryptionPublicKey: who.keys.encryption.publicKey,
    })),
    createdAt: 1,
    signer: { accountId: input.owner.accountId, signingPublicKey: input.owner.keys.signing.publicKey },
    signerSecretKey: input.owner.keys.signing.secretKey,
    teamKey: cc1.randomBytes(32),
  });
  return teamKeyVersionToJson(record);
}

/**
 * A member keys record claiming `accountId`, self-signed by keys the attacker made. `recovery`
 * sets the recovery key and, with `recoverySigner`, a recovery signature.
 */
export function forgeMemberKeys(
  accountId: string,
  memberKeysVersion: number,
  keys: Pairs,
  options: { recovery?: Uint8Array; recoverySigner?: KeyPair } = {},
) {
  const recovery = options.recovery ?? options.recoverySigner?.publicKey ?? cc1.signingKeyPair(cc1.randomBytes(32)).publicKey;
  return memberKeysToJson(
    createMemberKeys(
      cc1,
      {
        teamId: "team-1", accountId, memberKeysVersion, signingPublicKey: keys.signing.publicKey,
        encryptionPublicKey: keys.encryption.publicKey, recoveryPublicKey: recovery, createdAt: 1,
      },
      keys.signing.secretKey,
      options.recoverySigner ? { recoverySigningSecretKey: options.recoverySigner.secretKey } : {},
    ),
  );
}

/** The `member-kem` of keys someone else holds, as whoever made them would publish it (§15.2). */
export function kemOp(keys: Pairs, accountId: string, memberKeysVersion: number, teamId = "team-1"): WriteOp {
  const record = createMemberKem(POST_QUANTUM_SUITE, { teamId, accountId, memberKeysVersion } as MemberKeys, keys.signing.secretKey);
  return { op: "create", key: { type: "member-kem", teamId, accountId, memberKeysVersion }, record: memberKemToJson(record) };
}

/**
 * What gives `accountId` team key `version`, as the store serves it: its roster entry (§4.5,
 * D-37). `open` uses a bundle's keys, in the version's suite; `null` when it holds nothing.
 */
export async function accessOf(store: RecordStore, accountId: string, version: number, teamId = "team-1") {
  const record = await versionRecord(store, teamId, version);
  const entry = rosterEntryOf(record, accountId);
  return entry ? { memberKeysVersion: entry.memberKeysVersion, open: ({ published, pairs }: Pick<MemberBundle, "published" | "pairs">) =>
    openRosterEntry(record, entry, record.suite.kem ? deriveKemKeyPair(record.suite, published, pairs.signing.secretKey) : pairs.encryption) } : null;
}

/**
 * `cc1` without its wiped-key checks (plan 040), for forging records and streams under an all-zero
 * key, as a server would: the library itself refuses to.
 */
export const unguardedSuite: Suite = {
  ...cc1,
  aeadEncrypt: (key, nonce, ad, plaintext) => lib().crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, null, nonce, key),
  streamPush(key) {
    const sodium = lib();
    const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
    return {
      header,
      push: (chunk, ad, final) =>
        sodium.crypto_secretstream_xchacha20poly1305_push(
          state,
          chunk,
          ad,
          final ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
        ),
    };
  },
};
