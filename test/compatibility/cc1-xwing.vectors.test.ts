/**
 * cc1-xwing.draft1.json, the post-quantum draft (§15, D-72), checked by a second implementation:
 * X-Wing from Node's own ML-KEM, SHA-3 and X25519 (OpenSSL, not libsodium), payloads from the
 * library's encoder (not the generator's). The library's readers replay the file once they exist
 * (plan 047 step 3). Prepares SP-28; the relabelled cases are SP-17's.
 */
import * as nodeCrypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { bytes, enc, list, optional, string, u32, u64, type Field } from "../../src/encoding/canonical.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { loadVectors, toField, tohex, unhex, type VectorField } from "../support/vectors.js";

type Json = Record<string, unknown>;
interface Outcome { error: string; reason?: string }
interface Kem { payload: string; record: Json & { accountId: string; kemPublicKey: string; signature: string; memberKeysVersion: number } }
interface Wrapped { nonce: string; ciphertext: string }
interface Version {
  payload: string;
  recordHash: string;
  record: {
    suite: string; version: number; prevHash: string; createdAt: number; signature: string; wrappedPreviousKey: Wrapped | null;
    owners: { accountId: string; signingPublicKey: string }[];
    signer: { accountId: string; signingPublicKey: string };
    roster: { accountId: string; memberKeysVersion: number; keysHash: string; sealedTeamKey: string }[];
  };
}
interface Draft {
  suite: string;
  teamId: string;
  xwing: { vectors: { seed: string; pk: string; ct: string; ss: string }[]; refusedPublicKeys: { name: string; publicKey: string }[] };
  seal: {
    secretKey: string; publicKey: string; label: string; context: VectorField[]; body: string; sharedSecret: string; sealed: string;
    refused: ({ name: string; sealed: string; secretKey?: string; context?: VectorField[] } & Outcome)[];
  };
  accounts: Record<string, { signingSeed: string; keysHash: string; kemPayload: string; kemSecretKey: string; kemPublicKey: string }>;
  derivations: { name: string; accountId: string; teamId: string; memberKeysVersion: number; kemSecretKey: string }[];
  memberKem: Kem[];
  teamKeys: Record<string, string>;
  versions: Record<string, Version>;
  variants: Record<string, Version["record"]>;
  inbox: { secretKey: string; publicKey: string; linkKey: string; record: Json & { teamKeyVersion: number; publicKey: string; createdBy: string; createdAt: number; wrappedSecretKey: Wrapped } };
  contentKey: string;
  submittedAt: number;
  submission: { sealedEnvelope: string; submissionId: string };
  parts: { ciphertext: string; plaintext: string }[];
}

const v = loadVectors<Draft>("cc1-xwing.draft1.json");
const unb64 = (text: string) => new Uint8Array(Buffer.from(text, "base64url"));
const label = (name: string) => string(`crypto-convoy/${v.suite}/${name}`);
const blake = (value: Uint8Array) => cc1.hash(value);

// X-Wing (draft-connolly-cfrg-xwing-kem) from Node's primitives.
type NodeKem = { decapsulate?: (key: nodeCrypto.KeyObject, ciphertext: Uint8Array) => Buffer };
const { decapsulate } = nodeCrypto as unknown as NodeKem;
const privateKey = (prefix: string, raw: Uint8Array) =>
  nodeCrypto.createPrivateKey({ key: Buffer.concat([Buffer.from(prefix, "hex"), raw]), format: "der", type: "pkcs8" });
const publicDer = (key: nodeCrypto.KeyObject, length: number) =>
  new Uint8Array(nodeCrypto.createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-length));
function expand(secretKey: Uint8Array) {
  const seed = nodeCrypto.createHash("shake256", { outputLength: 96 }).update(secretKey).digest();
  const mlkem = privateKey("3054020100300b060960864801650304040204428040", seed.subarray(0, 64));
  const x25519 = privateKey("302e020100300506032b656e04220420", seed.subarray(64));
  return { mlkem, x25519, publicKey: new Uint8Array([...publicDer(mlkem, 1184), ...publicDer(x25519, 32)]) };
}
function decaps(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const { mlkem, x25519, publicKey } = expand(secretKey);
  const ctX = ciphertext.slice(1088, 1120);
  const peer = nodeCrypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), ctX]), format: "der", type: "spki" });
  const parts = [decapsulate!(mlkem, ciphertext.slice(0, 1088)), nodeCrypto.diffieHellman({ privateKey: x25519, publicKey: peer }), ctX, publicKey.slice(1184), Buffer.from("5c2e2f2f5e5c", "hex")];
  return new Uint8Array(nodeCrypto.createHash("sha3-256").update(Buffer.concat(parts)).digest());
}
/** §15.1 `open`; throws on any failure. */
function open(secretKey: string, sealed: Uint8Array, name: string, context: Field[]): Uint8Array {
  if (sealed.length < 1160) throw new Error("too short");
  const ss = decaps(unhex(secretKey), sealed.slice(0, 1120));
  return cc1.aeadDecrypt(ss, sealed.slice(1120, 1144), enc(label(name), ...context), sealed.slice(1144));
}

const teamContext = string(v.teamId);
const verify = (publicKey: Uint8Array, payload: Uint8Array, signature: string) => cc1.verify(publicKey, payload, unb64(signature));
const wrappedHash = (w: Wrapped) => blake(new Uint8Array([...unb64(w.nonce), ...unb64(w.ciphertext)]));
const signingKey = v.versions[1]!.record.signer.signingPublicKey;

/** §15.3: the payload of a version in this suite, seals hashed. */
function versionPayload(r: Version["record"]): Uint8Array {
  return enc(
    label("team-key-version"), teamContext, u32(r.version), bytes(unb64(r.prevHash)),
    list(r.owners, (o) => enc(string(o.accountId), bytes(unb64(o.signingPublicKey)))),
    list(r.roster, (e) => enc(string(e.accountId), u32(e.memberKeysVersion), bytes(unb64(e.keysHash)), bytes(blake(unb64(e.sealedTeamKey))))),
    optional(r.wrappedPreviousKey, (w) => bytes(wrappedHash(w))),
    string(r.signer.accountId), bytes(unb64(r.signer.signingPublicKey)), u64(r.createdAt),
  );
}

describe("cc1-xwing.draft1: payloads and signatures", () => {
  it("derives each member's X-Wing secret from the signing seed", () => {
    for (const [accountId, a] of Object.entries(v.accounts)) {
      const payload = enc(label("member-kem-seed"), teamContext, string(accountId), u32(1));
      expect(tohex(payload)).toBe(a.kemPayload);
      expect(tohex(cc1.keyedHash(unhex(a.signingSeed), payload))).toBe(a.kemSecretKey);
    }
    for (const d of v.derivations) {
      const seed = unhex(v.accounts[d.accountId]!.signingSeed);
      expect(tohex(cc1.keyedHash(seed, enc(label("member-kem-seed"), string(d.teamId), string(d.accountId), u32(d.memberKeysVersion))))).toBe(d.kemSecretKey);
      expect(d.kemSecretKey).not.toBe(v.accounts[d.accountId]!.kemSecretKey);
    }
  });

  it("signs each member-kem record with the member's signing key", () => {
    for (const { payload, record } of v.memberKem) {
      const built = enc(label("member-kem"), teamContext, string(record.accountId), u32(record.memberKeysVersion), bytes(unb64(record.kemPublicKey)));
      expect(tohex(built)).toBe(payload);
      expect(tohex(unb64(record.kemPublicKey))).toBe(v.accounts[record.accountId]!.kemPublicKey);
      expect(verify(cc1.signingKeyPair(unhex(v.accounts[record.accountId]!.signingSeed)).publicKey, built, record.signature)).toBe(true);
    }
  });

  it("chains the switched versions onto the cc1 one, with the seals hashed", () => {
    expect(v.versions[1]!.record.suite).toBe("cc1");
    for (const n of [2, 3]) {
      const { record, payload, recordHash } = v.versions[n]!;
      expect(record.suite).toBe(v.suite);
      expect(tohex(versionPayload(record))).toBe(payload);
      expect(tohex(blake(unhex(payload)))).toBe(recordHash);
      expect(tohex(unb64(record.prevHash))).toBe(v.versions[n - 1]!.recordHash);
      expect(verify(unb64(signingKey), unhex(payload), record.signature)).toBe(true);
      const link = record.wrappedPreviousKey!;
      const previous = cc1.aeadDecrypt(unhex(v.teamKeys[n]!), unb64(link.nonce), enc(label("team-key-link"), teamContext, u32(n)), unb64(link.ciphertext));
      expect(tohex(previous)).toBe(v.teamKeys[n - 1]);
    }
  });

  it.each(["cc1LabelsV2", "otherDraftLabelsV2", "sealsNotHashedV2", "otherSealV2"])("%s carries a signature this suite's payload doesn't verify", (name) => {
    const record = v.variants[name]!;
    expect(record.suite).toBe(v.suite);
    expect(verify(unb64(signingKey), versionPayload(record), record.signature)).toBe(false);
  });

  it("wraps the inbox secret under the team key, and hashes the public key into a \"3\" link", () => {
    const { record, publicKey, secretKey, linkKey } = v.inbox;
    const ad = enc(label("inbox-key"), teamContext, string("inbox-1"), u32(record.teamKeyVersion), bytes(unhex(publicKey)), string(record.createdBy), u64(record.createdAt));
    const opened = cc1.aeadDecrypt(unhex(v.teamKeys[record.teamKeyVersion]!), unb64(record.wrappedSecretKey.nonce), ad, unb64(record.wrappedSecretKey.ciphertext));
    expect(tohex(opened)).toBe(secretKey);
    expect(tohex(unb64(record.publicKey))).toBe(publicKey);
    expect(linkKey).toBe("3" + Buffer.from(blake(enc(label("inbox-public-key"), bytes(unhex(publicKey))))).toString("base64url"));
    expect(linkKey).toHaveLength(44);
  });
});

// Node has ML-KEM from 24.7; older versions run the tests above only.
describe.skipIf(!decapsulate)("cc1-xwing.draft1: X-Wing, by a second implementation", () => {
  it("gives the X-Wing draft's own vectors", () => {
    expect(v.xwing.vectors).toHaveLength(3);
    for (const { seed, pk, ct, ss } of v.xwing.vectors) {
      expect(tohex(expand(unhex(seed)).publicKey)).toBe(pk);
      expect(tohex(decaps(unhex(seed), unhex(ct)))).toBe(ss);
    }
  });

  it("computes every public key from its secret", () => {
    for (const { kemSecretKey, kemPublicKey } of Object.values(v.accounts)) expect(tohex(expand(unhex(kemSecretKey)).publicKey)).toBe(kemPublicKey);
    expect(tohex(expand(unhex(v.inbox.secretKey)).publicKey)).toBe(v.inbox.publicKey);
  });

  it("opens the seal", () => {
    const { secretKey, sealed, context, body, sharedSecret } = v.seal;
    expect(tohex(decaps(unhex(secretKey), unhex(sealed).slice(0, 1120)))).toBe(sharedSecret);
    expect(tohex(open(secretKey, unhex(sealed), v.seal.label, context.map(toField)))).toBe(body);
    expect(unhex(sealed)).toHaveLength(unhex(body).length + 1160);
  });

  it.each(v.seal.refused)("doesn't open: $name", ({ sealed, secretKey, context }) => {
    expect(() => open(secretKey ?? v.seal.secretKey, unhex(sealed), v.seal.label, (context ?? v.seal.context).map(toField))).toThrow(/too short|Authenticated decryption failed/);
  });

  it("opens every roster entry of the switched versions", () => {
    let opened = 0;
    for (const n of [2, 3]) {
      for (const entry of v.versions[n]!.record.roster) {
        const { kemSecretKey, keysHash } = v.accounts[entry.accountId]!;
        expect(tohex(unb64(entry.keysHash))).toBe(keysHash);
        expect(unb64(entry.sealedTeamKey)).toHaveLength(1192);
        expect(tohex(open(kemSecretKey, unb64(entry.sealedTeamKey), "roster-seal", [u32(n), bytes(unhex(keysHash))]))).toBe(v.teamKeys[n]);
        opened++;
      }
    }
    expect(opened).toBe(5);
  });

  it("opens the submission's envelope", () => {
    const context = [teamContext, string("inbox-1"), string(v.submission.submissionId)];
    const envelope = enc(bytes(unhex(v.contentKey)), u64(v.submittedAt), list(v.parts, (p) => enc(u32(v.parts.indexOf(p)), u64(unhex(p.ciphertext).length), bytes(blake(unhex(p.ciphertext))), bytes(new Uint8Array()))));
    expect(tohex(open(v.inbox.secretKey, unb64(v.submission.sealedEnvelope), "submission", context))).toBe(tohex(envelope));
  });
});
