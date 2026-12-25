/**
 * A suite's label prefix binds everything made in it (§1, review 059 G): with a second suite, a
 * server changing a record's `suite` must make it fail. SP-17's relabelling half; a copy of cc1
 * with another prefix stands for the second suite, so only the prefix differs. The post-quantum
 * suite's own relabelled records are in its vectors.
 */
import { describe, expect, it } from "vitest";
import { partRefKey } from "../../src/blocks/part-ref.js";
import { open, seal } from "../../src/blocks/seal.js";
import { sign, verify } from "../../src/blocks/sign.js";
import { streamDecrypt, streamEncrypt } from "../../src/blocks/stream.js";
import { unwrap, wrap } from "../../src/blocks/wrap.js";
import { string, u32 } from "../../src/encoding/canonical.js";
import { LABELS, labelled } from "../../src/encoding/labels.js";
import { keysHash, parseMemberKeys } from "../../src/records/member-keys.js";
import { bundleKeyPairs } from "../../src/records/member-keys-wrap.js";
import { createTeamKeyVersion } from "../../src/records/team-key-version.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import type { Suite } from "../../src/suites/suite.js";
import { verifyChain } from "../../src/team/chain.js";
import { sampleRecords } from "../support/records.js";
import { tohex } from "../support/vectors.js";

const other: Suite = { ...cc1, id: "other", labelPrefix: "crypto-convoy/other/" };
const key = cc1.randomBytes(32);
const context = [string("team-1"), u32(1)];
const text = new TextEncoder().encode("body");
const decryptionFailed = expect.objectContaining({ code: "DECRYPTION_FAILED" });

describe("a suite's label prefix", () => {
  it("cc1's is frozen: every stored signature, hash and ciphertext contains it", () => {
    expect(cc1.labelPrefix).toBe("crypto-convoy/v1/");
    for (const name of LABELS) expect(tohex(labelled(cc1, name))).toBe(tohex(string(`crypto-convoy/v1/${name}`)));
  });

  it("wrap: opens in its own suite only", () => {
    const wrapped = wrap(cc1, key, "item-key", context, text);
    expect(unwrap(cc1, key, "item-key", context, wrapped)).toEqual(text);
    expect(() => unwrap(other, key, "item-key", context, wrapped)).toThrow(decryptionFailed);
  });

  it("seal: opens in its own suite only", () => {
    const pair = cc1.generateEncryptionKeyPair();
    const sealed = seal(cc1, pair.publicKey, "submission", context, text);
    expect(open(cc1, pair, "submission", context, sealed)).toEqual(text);
    expect(() => open(other, pair, "submission", context, sealed)).toThrow(decryptionFailed);
  });

  it("sign: verifies in its own suite only", () => {
    const pair = cc1.signingKeyPair(cc1.generateSigningSeed());
    const signature = sign(cc1, pair.secretKey, "member-keys", context);
    expect(() => verify(cc1, pair.publicKey, "member-keys", context, signature)).not.toThrow();
    expect(() => verify(other, pair.publicKey, "member-keys", context, signature)).toThrow(
      expect.objectContaining({ code: "TRUST_FAILURE", reason: "bad_signature" }),
    );
  });

  it("stream and part references: their own suite only", () => {
    const { ciphertext } = streamEncrypt(cc1, key, "item-part", context, text);
    expect(streamDecrypt(cc1, key, "item-part", context, ciphertext)).toEqual(text);
    expect(() => streamDecrypt(other, key, "item-part", context, ciphertext)).toThrow(decryptionFailed);
    expect(tohex(partRefKey(other, key))).not.toBe(tohex(partRefKey(cc1, key)));
  });
});

describe("a chain written in another suite than its members' keys", () => {
  const { records, secrets } = sampleRecords();
  const keys = parseMemberKeys(records["member-keys"], { teamId: "team-1", accountId: "alice" });
  const { signing } = bundleKeyPairs(cc1, secrets.bundle);
  const signer = { accountId: "alice", signingPublicKey: signing.publicKey };
  const version = (hash: Uint8Array) =>
    createTeamKeyVersion(other, {
      teamId: "team-1", version: 1, prevHash: new Uint8Array(32), owners: [signer], createdAt: 1,
      roster: [{ accountId: "alice", memberKeysVersion: 1, keysHash: hash, encryptionPublicKey: keys.encryptionPublicKey }],
      signer, signerSecretKey: signing.secretKey, teamKey: secrets.teamKey,
    });

  it("pins the keys by the hash of their own suite", () => {
    expect(() => verifyChain({ records: [version(keysHash(keys))], anchors: [], memberKeys: [keys] })).not.toThrow();
  });

  it("refuses a hash computed in the chain's suite", () => {
    const wrong = keysHash({ ...keys, suite: other });
    expect(tohex(wrong)).not.toBe(tohex(keysHash(keys)));
    expect(() => verifyChain({ records: [version(wrong)], anchors: [], memberKeys: [keys] })).toThrow(
      expect.objectContaining({ code: "TRUST_FAILURE", reason: "key_mismatch" }),
    );
  });
});
