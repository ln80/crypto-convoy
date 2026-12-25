// member-kem (§15.2): a member's X-Wing public key for one version of their member keys. Public.
import { assertLive } from "../blocks/live.js";
import { sign, verify } from "../blocks/sign.js";
import { bytes, string, u32, type Field } from "../encoding/canonical.js";
import { b64, type JsonRecord } from "../encoding/json.js";
import { labelled } from "../encoding/labels.js";
import { isConvoyError } from "../errors.js";
import type { KeyPair, Suite } from "../suites/suite.js";
import { expectContext, readEncryptionKey, readRecord, writeHeader, type RecordHeader } from "./common.js";
import { namesVersion, type MemberKeys } from "./member-keys.js";

const MEMBER_KEM = "member-kem";
const SEED = 32;

/** The member keys it belongs to: its private half is derived from their signing seed. */
export interface MemberKemContext {
  readonly teamId: string;
  readonly accountId: string;
  readonly memberKeysVersion: number;
}

export interface MemberKem extends RecordHeader, MemberKemContext {
  readonly kemPublicKey: Uint8Array;
  readonly signature: Uint8Array;
}

const contextFields = (c: MemberKemContext): Field[] => [string(c.teamId), string(c.accountId), u32(c.memberKeysVersion)];
const signedFields = (r: MemberKemContext & Pick<MemberKem, "kemPublicKey">): Field[] => [...contextFields(r), bytes(r.kemPublicKey)];

/**
 * The X-Wing pair of a set of member keys, derived from their signing seed; the caller wipes its
 * secret. `signingSecretKey` is libsodium's: seed ‖ public key. A wiped one is a plain `Error`: it
 * would give a secret anyone can compute.
 */
export function deriveKemKeyPair(suite: Suite, context: MemberKemContext, signingSecretKey: Uint8Array): KeyPair {
  const seed = signingSecretKey.subarray(0, SEED);
  assertLive(suite, seed);
  const secretKey = suite.keyedHash(seed, labelled(suite, "member-kem-seed", ...contextFields(context)));
  return { publicKey: suite.encryptionPublicKey(secretKey), secretKey };
}

/** The record publishing the derived key, signed by the same member keys. */
export function createMemberKem(suite: Suite, context: MemberKemContext, signingSecretKey: Uint8Array): MemberKem {
  const pair = deriveKemKeyPair(suite, context, signingSecretKey);
  suite.wipe(pair.secretKey);
  const { teamId, accountId, memberKeysVersion } = context;
  const unsigned = { teamId, accountId, memberKeysVersion, kemPublicKey: pair.publicKey };
  return { v: 1, suite, ...unsigned, signature: sign(suite, signingSecretKey, "member-kem", signedFields(unsigned)) };
}

/** §8 steps 1–4, for the published member keys it belongs to: their signing key signs it. */
export function parseMemberKem(json: unknown, keys: Pick<MemberKeys, "teamId" | "accountId" | "memberKeysVersion" | "signingPublicKey">): MemberKem {
  const { header, fields } = readRecord(json, MEMBER_KEM, ["teamId", "accountId", "memberKeysVersion", "kemPublicKey", "signature"]);
  const { suite } = header;
  const record: MemberKem = {
    ...header,
    teamId: fields.id("teamId"),
    accountId: fields.id("accountId"),
    memberKeysVersion: fields.u32("memberKeysVersion", 1),
    kemPublicKey: readEncryptionKey(fields, "kemPublicKey", suite),
    signature: fields.bytes("signature", suite.sizes.signature),
  };
  expectContext({ teamId: keys.teamId, accountId: keys.accountId, memberKeysVersion: keys.memberKeysVersion }, { ...record });
  verify(suite, keys.signingPublicKey, MEMBER_KEM, signedFields(record), record.signature);
  return record;
}

/** The key published for `keys` in a team's list; one that fails its checks, or in an unknown suite, is missing (§15.2). */
export function listedMemberKem(jsons: readonly unknown[], keys: MemberKeys): MemberKem | undefined {
  for (const json of jsons) {
    if (!namesVersion(json, keys.accountId, keys.memberKeysVersion)) continue;
    try {
      return parseMemberKem(json, keys);
    } catch (error) {
      if (!isConvoyError(error)) throw error;
    }
  }
  return undefined;
}

export function memberKemToJson(record: MemberKem): JsonRecord {
  return {
    ...writeHeader(MEMBER_KEM, record.suite),
    teamId: record.teamId,
    accountId: record.accountId,
    memberKeysVersion: record.memberKeysVersion,
    kemPublicKey: b64(record.kemPublicKey),
    signature: b64(record.signature),
  };
}
