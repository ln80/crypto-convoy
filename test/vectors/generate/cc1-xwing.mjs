// cc1-xwing.draft1.json: the post-quantum suite's draft (§15). Not frozen: delete the file and
// generate it again when the draft changes, under the next draft number.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  account, b64u, blake, encode, fixed, hex, label, listOf, optionalOf, sodium,
  unhex, wrapWith, wrappedHashOf, wrappedJson, writeVectors,
} from "./common.mjs";

const SUITE = "cc1-xwing-draft1";
const TEAM = "team-1";
const T0 = 1_700_000_000;
const kat = JSON.parse(readFileSync(join(import.meta.dirname, "xwing-draft-11.json"), "utf8"));

/** §15.1: labels name the suite. `suite` is "cc1" for the records that stay there. */
const suiteLabel = (suite, name) => (suite === "cc1" ? label(name) : ["string", `crypto-convoy/${suite}/${name}`]);
const concat = (...parts) => new Uint8Array(Buffer.concat(parts));

function wrapIn(suite, key, nonce, name, context, plaintext) {
  if (suite === "cc1") return wrapWith(key, nonce, name, context, plaintext);
  const ad = encode([suiteLabel(suite, name), ...context]);
  return { nonce, ciphertext: sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, null, nonce, key) };
}

/** §15.1 `seal`: ct ‖ nonce ‖ wrap(ss, …), from a named encapsulation seed and nonce. */
function sealTo(publicKey, name, context, body, id, suite = SUITE) {
  const eseed = fixed(`xwing ${id} eseed`, 64);
  const nonce = fixed(`xwing ${id} nonce`, 24);
  const { ciphertext, sharedSecret } = sodium.crypto_kem_xwing_enc_deterministic(publicKey, eseed);
  const w = wrapIn(suite, sharedSecret, nonce, name, context, body);
  return { eseed, nonce, sharedSecret, sealed: concat(ciphertext, nonce, w.ciphertext) };
}

// Members: cc1 member keys, and the X-Wing keys derived from their signing seeds (§15.2).
const seedOf = (who) => fixed(`${who.accountId} signing seed`, 32);
const kemPayload = (who, version = 1, team = TEAM) => encode([suiteLabel(SUITE, "member-kem-seed"), ["string", team], ["string", who.accountId], ["u32", version]]);
const kemSecret = (who, version, team) => sodium.crypto_generichash(32, kemPayload(who, version, team), seedOf(who));
const kemPublic = (secret) => sodium.crypto_kem_xwing_seed_keypair(secret).publicKey;
const member = (name) => {
  const who = account(name);
  const kemSecretKey = kemSecret(who);
  return { ...who, kemSecretKey, kemPublicKey: kemPublic(kemSecretKey) };
};
const [alice, bob, carol] = ["alice", "bob", "carol"].map(member);
const sign = (who, message) => sodium.crypto_sign_detached(message, who.signingSecretKey);
const recoveryOf = (who) => sodium.crypto_sign_seed_keypair(fixed(`${who.accountId} recovery seed`, 32)).publicKey;
const keysFields = (who) => [["string", TEAM], ["string", who.accountId], ["u32", 1],
  ["bytes", hex(who.signingPublicKey)], ["bytes", hex(who.encryptionPublicKey)], ["bytes", hex(recoveryOf(who))]];
const keysHashOf = (who) => blake(encode([label("member-keys-hash"), ...keysFields(who)]));
const memberKeys = (who) => ({
  v: 1, suite: "cc1", type: "member-keys", teamId: TEAM, accountId: who.accountId, memberKeysVersion: 1,
  signingPublicKey: b64u(who.signingPublicKey), encryptionPublicKey: b64u(who.encryptionPublicKey), recoveryPublicKey: b64u(recoveryOf(who)),
  createdAt: T0, signature: b64u(sign(who, encode([label("member-keys"), ...keysFields(who), ["u64", T0]]))),
});

function memberKem(who, { publicKey = who.kemPublicKey, signer = who, version = 1, labels = SUITE } = {}) {
  const payload = encode([suiteLabel(labels, "member-kem"), ["string", TEAM], ["string", who.accountId], ["u32", version], ["bytes", hex(publicKey)]]);
  return {
    payload: hex(payload),
    record: {
      v: 1, suite: SUITE, type: "member-kem", teamId: TEAM, accountId: who.accountId, memberKeysVersion: version,
      kemPublicKey: b64u(publicKey), signature: b64u(sign(signer, payload)),
    },
  };
}

// Public keys libsodium refuses: an X25519 half of low order, an ML-KEM coefficient above q.
const lowOrder = alice.kemPublicKey.slice().fill(0, 1184);
const unreduced = alice.kemPublicKey.slice();
unreduced.set([0xff, 0xff], 0);
for (const key of [lowOrder, unreduced]) {
  let refused = false;
  try { sodium.crypto_kem_xwing_enc(key); } catch { refused = true; }
  if (!refused) throw new Error("libsodium accepted a key the vectors say it refuses");
}

// Seals.
const sealContext = [["string", TEAM], ["string", "inbox-1"], ["string", "submission-42"]];
const sealBody = new TextEncoder().encode("sealed body");
const seal = sealTo(alice.kemPublicKey, "submission", sealContext, sealBody, "seal");
const flip = (bytes, at) => { const out = bytes.slice(); out[at] ^= 1; return out; };
const sealCase = (name, sealed, extra = {}) => ({ name, sealed: hex(sealed), ...extra, error: "DECRYPTION_FAILED" });

// Team key versions (§15.3): v1 in cc1, v2 switches with the same roster, v3 adds carol.
const teamKeys = [null, fixed("xwing team key 1", 32), fixed("xwing team key 2", 32), fixed("xwing team key 3", 32)];
const zero = new Uint8Array(32);
const ownerRef = (who) => ({ accountId: who.accountId, signingPublicKey: who.signingPublicKey });
function versionRecord({ version, suite, labels = suite, prevHash, roster, hashSeals = suite !== "cc1", id = `v${version}` }) {
  const entries = roster.map((who) => {
    const keysHash = keysHashOf(who);
    const context = [["u32", version], ["bytes", hex(keysHash)]];
    const sealed = suite === "cc1"
      ? sodium.crypto_box_seal(encode([label("roster-seal"), ...context, ["bytes", hex(teamKeys[version])]]), who.encryptionPublicKey)
      : sealTo(who.kemPublicKey, "roster-seal", context, teamKeys[version], `${id} ${who.accountId}`, labels).sealed;
    return { accountId: who.accountId, keysHash, sealed };
  });
  const link = version === 1 ? null
    : wrapIn(labels, teamKeys[version], fixed(`xwing link nonce ${id}`, 24), "team-key-link", [["string", TEAM], ["u32", version]], teamKeys[version - 1]);
  const createdAt = T0 + version;
  const payload = encode([
    suiteLabel(labels, "team-key-version"), ["string", TEAM], ["u32", version], ["bytes", hex(prevHash)],
    listOf([[["string", "alice"], ["bytes", hex(alice.signingPublicKey)]]]),
    listOf(entries.map((e) => [["string", e.accountId], ["u32", 1], ["bytes", hex(e.keysHash)], ["bytes", hex(hashSeals ? blake(e.sealed) : e.sealed)]])),
    optionalOf(link && [["bytes", hex(wrappedHashOf(link))]]),
    ["string", "alice"], ["bytes", hex(alice.signingPublicKey)], ["u64", createdAt],
  ]);
  const signer = { accountId: "alice", signingPublicKey: b64u(ownerRef(alice).signingPublicKey) };
  return {
    record: {
      v: 1, suite, type: "team-key-version", teamId: TEAM, version, prevHash: b64u(prevHash), owners: [signer],
      roster: entries.map((e) => ({ accountId: e.accountId, memberKeysVersion: 1, keysHash: b64u(e.keysHash), sealedTeamKey: b64u(e.sealed) })),
      wrappedPreviousKey: link && wrappedJson(link), signer, createdAt, signature: b64u(sign(alice, payload)),
    },
    payload: hex(payload),
    recordHash: hex(blake(payload)),
  };
}
const v1 = versionRecord({ version: 1, suite: "cc1", prevHash: zero, roster: [alice, bob] });
const v2 = versionRecord({ version: 2, suite: SUITE, prevHash: unhex(v1.recordHash), roster: [alice, bob] });
const v3 = versionRecord({ version: 3, suite: SUITE, prevHash: unhex(v2.recordHash), roster: [alice, bob, carol] });
const next = (options) => versionRecord({ version: 2, suite: SUITE, prevHash: unhex(v1.recordHash), roster: [alice, bob], ...options }).record;
const variants = {
  newTeamV1: versionRecord({ version: 1, suite: SUITE, prevHash: zero, roster: [alice], id: "new team" }).record,
  backV3: versionRecord({ version: 3, suite: "cc1", prevHash: unhex(v2.recordHash), roster: [alice, bob], id: "back" }).record,
  cc1LabelsV2: next({ labels: "cc1", id: "cc1 labels" }),
  otherDraftLabelsV2: next({ labels: "cc1-xwing-draft0", id: "draft0 labels" }),
  sealsNotHashedV2: next({ hashSeals: false, id: "seals not hashed" }),
  relabelledV2: { ...v2.record, suite: "cc1" },
  otherSealV2: { ...v2.record, roster: [{ ...v2.record.roster[0], sealedTeamKey: v3.record.roster[0].sealedTeamKey }, v2.record.roster[1]] },
};
const fails = (error, reason) => ({ error, ...(reason && { reason }) });
const chainCases = [
  { name: "a cc1 team that switches", chain: [1, 2, 3], expect: { current: 3 } },
  { name: "a team that starts in the suite", chain: ["newTeamV1"], expect: { current: 1 } },
  { name: "back to cc1 after the switch", chain: [1, 2, "backV3"], expect: fails("TRUST_FAILURE", "chain_conflict") },
  { name: "signed with cc1 labels", chain: [1, "cc1LabelsV2"], expect: fails("TRUST_FAILURE", "bad_signature") },
  { name: "signed with another draft's labels", chain: [1, "otherDraftLabelsV2"], expect: fails("TRUST_FAILURE", "bad_signature") },
  { name: "seals signed whole, not hashed", chain: [1, "sealsNotHashedV2"], expect: fails("TRUST_FAILURE", "bad_signature") },
  { name: "a seal swapped for another", chain: [1, "otherSealV2"], expect: fails("TRUST_FAILURE", "bad_signature") },
  { name: "suite changed to cc1", chain: [1, "relabelledV2"], expect: fails("MALFORMED_RECORD") },
];

// An inbox and a submission (§15.4).
const inboxSecret = fixed("xwing inbox secret", 32);
const inboxPublic = kemPublic(inboxSecret);
const inboxCreatedAt = T0 + 700;
const inboxWrap = wrapIn(SUITE, teamKeys[2], fixed("xwing inbox nonce", 24), "inbox-key", [
  ["string", TEAM], ["string", "inbox-1"], ["u32", 2], ["bytes", hex(inboxPublic)], ["string", "alice"], ["u64", inboxCreatedAt],
], inboxSecret);
const inbox = {
  v: 1, suite: SUITE, type: "inbox", teamId: TEAM, inboxId: "inbox-1", teamKeyVersion: 2, publicKey: b64u(inboxPublic),
  createdBy: "alice", createdAt: inboxCreatedAt, wrappedSecretKey: wrappedJson(inboxWrap),
};
const inboxHash = blake(encode([suiteLabel(SUITE, "inbox-public-key"), ["bytes", hex(inboxPublic)]]));
const linkKey = "3" + b64u(inboxHash);

const contentKey = fixed("xwing content key", 32);
const plaintexts = [new TextEncoder().encode("a message from outside"), fixed("xwing attachment", 64)];
const parts = plaintexts.map((plaintext, index) => {
  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(contentKey);
  const ad = encode([suiteLabel(SUITE, "submission-part"), ["u32", index]]);
  return concat(header, sodium.crypto_secretstream_xchacha20poly1305_push(state, plaintext, ad, sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL));
});
const submittedAt = T0 + 900;
const envelope = encode([["bytes", hex(contentKey)], ["u64", submittedAt],
  listOf(parts.map((ct, index) => [["u32", index], ["u64", ct.length], ["bytes", hex(blake(ct))], ["bytes", ""]]))]);
const submissionFor = (inboxId, id, suite = SUITE) =>
  sealTo(inboxPublic, "submission", [["string", TEAM], ["string", inboxId], ["string", "submission-42"]], envelope, id, suite).sealed;
const submission = {
  v: 1, suite: SUITE, type: "submission", teamId: TEAM, inboxId: "inbox-1", submissionId: "submission-42",
  sealedEnvelope: b64u(submissionFor("inbox-1", "envelope")),
};

const kems = [alice, bob, carol].map((who) => memberKem(who));
const aliceKem = kems[0].record;
const kemCase = (name, record, error, reason) => ({ name, record, ...fails(error, reason) });

writeVectors("cc1-xwing.draft1.json", {
  file: "cc1-xwing.draft1",
  covers: "Protocol §15, a draft: not frozen, replaced when the draft changes",
  suite: SUITE,
  xwing: { ...kat, refusedPublicKeys: [{ name: "X25519 half of low order", publicKey: hex(lowOrder) }, { name: "ML-KEM coefficient not reduced", publicKey: hex(unreduced) }] },
  seal: {
    secretKey: hex(alice.kemSecretKey), publicKey: hex(alice.kemPublicKey), label: "submission", context: sealContext, body: hex(sealBody),
    eseed: hex(seal.eseed), nonce: hex(seal.nonce), sharedSecret: hex(seal.sharedSecret), sealed: hex(seal.sealed),
    refused: [
      sealCase("ML-KEM ciphertext changed", flip(seal.sealed, 5)),
      sealCase("X25519 ciphertext changed", flip(seal.sealed, 1100)),
      sealCase("nonce changed", flip(seal.sealed, 1125)),
      sealCase("body changed", flip(seal.sealed, 1150)),
      sealCase("shorter than the overhead", seal.sealed.slice(0, 1159)),
      sealCase("trailing byte", concat(seal.sealed, new Uint8Array(1))),
      sealCase("another recipient", seal.sealed, { secretKey: hex(bob.kemSecretKey) }),
      sealCase("another context", seal.sealed, { context: [...sealContext.slice(0, 2), ["string", "submission-43"]] }),
      sealCase("sealed with cc1 labels", sealTo(alice.kemPublicKey, "submission", sealContext, sealBody, "seal cc1 labels", "cc1").sealed),
    ],
  },
  teamId: TEAM,
  accounts: Object.fromEntries([alice, bob, carol].map((who) => [who.accountId, {
    signingSeed: hex(seedOf(who)), encryptionSecretKey: hex(who.encryptionSecretKey), keysHash: hex(keysHashOf(who)),
    kemPayload: hex(kemPayload(who)), kemSecretKey: hex(who.kemSecretKey), kemPublicKey: hex(who.kemPublicKey),
  }])),
  derivations: [["another member keys version", 2, TEAM], ["another team", 1, "team-2"]].map(([name, version, team]) => ({
    name, accountId: "alice", teamId: team, memberKeysVersion: version, kemSecretKey: hex(kemSecret(alice, version, team)),
  })),
  memberKeys: [alice, bob, carol].map(memberKeys),
  memberKem: kems,
  // Read as alice's, version 1.
  memberKemRefused: [
    kemCase("signed by someone else", memberKem(alice, { signer: bob }).record, "TRUST_FAILURE", "bad_signature"),
    kemCase("signed with cc1 labels", memberKem(alice, { labels: "cc1" }).record, "TRUST_FAILURE", "bad_signature"),
    kemCase("another member's key under her signature", { ...aliceKem, kemPublicKey: kems[1].record.kemPublicKey }, "TRUST_FAILURE", "bad_signature"),
    kemCase("another member's record", kems[1].record, "TRUST_FAILURE", "context_mismatch"),
    kemCase("another member keys version", memberKem(alice, { version: 2 }).record, "TRUST_FAILURE", "context_mismatch"),
    kemCase("signed key of low order", memberKem(alice, { publicKey: lowOrder }).record, "MALFORMED_RECORD"),
    kemCase("signed key not reduced", memberKem(alice, { publicKey: unreduced }).record, "MALFORMED_RECORD"),
    kemCase("key of 1215 bytes", memberKem(alice, { publicKey: alice.kemPublicKey.slice(0, 1215) }).record, "MALFORMED_RECORD"),
    kemCase("declared in cc1", { ...aliceKem, suite: "cc1" }, "UNSUPPORTED_VERSION"),
    kemCase("another draft", { ...aliceKem, suite: "cc1-xwing-draft0" }, "UNSUPPORTED_VERSION"),
    kemCase("the final id, not yet assigned", { ...aliceKem, suite: "cc1-xwing" }, "UNSUPPORTED_VERSION"),
  ],
  // Records that never declare this suite (§15.1).
  otherRecordsRefused: [kemCase("member keys", { ...memberKeys(alice), suite: SUITE }, "UNSUPPORTED_VERSION")],
  teamKeys: Object.fromEntries(teamKeys.slice(1).map((key, i) => [i + 1, hex(key)])),
  versions: { 1: v1, 2: v2, 3: v3 },
  variants,
  chainCases,
  inbox: { secretKey: hex(inboxSecret), publicKey: hex(inboxPublic), record: inbox, linkKey },
  // `beginSubmission` with `linkKey` and the inbox's public key, unless the case names its own (§15.4).
  linkRefused: [
    { name: "another public key", publicKey: b64u(alice.kemPublicKey), ...fails("TRUST_FAILURE", "key_mismatch") },
    { name: "no public key", publicKey: null, ...fails("MALFORMED_RECORD") },
    { name: "a cc1 public key", publicKey: b64u(alice.encryptionPublicKey), ...fails("MALFORMED_RECORD") },
    { name: "hash of 31 bytes", linkKey: "3" + b64u(inboxHash.slice(0, 31)), ...fails("MALFORMED_RECORD") },
    { name: "hash as a share secret", linkKey: "2" + b64u(inboxHash), ...fails("UNSUPPORTED_VERSION") },
  ],
  contentKey: hex(contentKey),
  submittedAt,
  submission,
  parts: parts.map((ct, i) => ({ ciphertext: hex(ct), plaintext: hex(plaintexts[i]) })),
  submissionRefused: [
    { name: "sealed for another inbox id", record: { ...submission, sealedEnvelope: b64u(submissionFor("inbox-2", "other inbox")) }, ...fails("DECRYPTION_FAILED") },
    { name: "served under another submission id", record: { ...submission, submissionId: "submission-43" }, ...fails("DECRYPTION_FAILED") },
    { name: "sealed with cc1 labels", record: { ...submission, sealedEnvelope: b64u(submissionFor("inbox-1", "cc1 envelope", "cc1")) }, ...fails("DECRYPTION_FAILED") },
    { name: "a cc1 submission to this inbox", record: { ...submission, suite: "cc1" }, ...fails("TRUST_FAILURE", "context_mismatch") },
  ],
});
