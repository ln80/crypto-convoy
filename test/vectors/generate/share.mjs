// share.v1.json: a link share's derived secret, record and link value (§3.5, §4.12), with refused cases.
import { b64u, blake, encode, fixed, hex, label, listOf, sodium, wrapWith, wrappedHashOf, wrappedJson, writeVectors } from "./common.mjs";

const ids = { teamId: "team-1", itemId: "item-1", shareId: "share-1" };
const teamKey = fixed("share team key", 32);
const itemKey = fixed("share item key", 32);
const context = ({ teamId, itemId, shareId }) => [["string", teamId], ["string", itemId], ["string", shareId]];

const secretOf = (key, c) => sodium.crypto_generichash(32, encode([label("share-secret"), ...context(c)]), key);
const linkOf = (secret) => "2" + b64u(secret);

// The item the share opens, with one part.
const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(itemKey);
const plaintext = new TextEncoder().encode("hello, client");
const part = new Uint8Array(Buffer.concat([header, sodium.crypto_secretstream_xchacha20poly1305_push(
  state, plaintext, encode([label("item-part"), ["u32", 0]]), sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
)]));
const manifest = encode([listOf([[["u32", 0], ["u64", part.length], ["bytes", hex(blake(part))], ["bytes", ""]]])]);
const itemIds = [["string", ids.teamId], ["string", ids.itemId]];
const wrappedManifest = wrapWith(itemKey, fixed("share manifest nonce", 24), "item-manifest", itemIds, manifest);
const manifestHash = wrappedHashOf(wrappedManifest);
const shareOf = (secret, c, nonce, plaintext = itemKey, hash = manifestHash) => ({
  v: 1, suite: "cc1", type: "share", ...c,
  wrappedItemKey: wrappedJson(wrapWith(secret, fixed(nonce, 24), "share-item-key", [...context(c), ["bytes", hex(hash)]], plaintext)),
});
const createdAt = 1_700_000_600;
const wrappedItemKey = wrapWith(teamKey, fixed("share item key nonce", 24), "item-key", [
  ...itemIds, ["u32", 1], ["string", "alice"], ["u64", createdAt], ["bytes", hex(manifestHash)],
], itemKey);
const itemRecord = {
  v: 1, suite: "cc1", type: "item", teamId: ids.teamId, itemId: ids.itemId, teamKeyVersion: 1, createdBy: "alice", createdAt,
  wrappedManifest: wrappedJson(wrappedManifest), wrappedItemKey: wrappedJson(wrappedItemKey),
};

const secret = secretOf(teamKey, ids);
const linkKey = linkOf(secret);
const record = shareOf(secret, ids, "share nonce");

// What someone who opened another link can write with the item key: a new manifest and part (review 092 B).
const forgedManifest = wrapWith(itemKey, fixed("share forged manifest nonce", 24), "item-manifest", itemIds, manifest);
const { wrappedItemKey: _, ...withoutKey } = record;
const shortNonce = { ...record.wrappedItemKey, nonce: b64u(fixed("share nonce", 23)) };
// 32 bytes leave two unused bits in the last character: set, they would be a second encoding.
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const trailingBits = linkKey.slice(0, -1) + alphabet[alphabet.indexOf(linkKey.at(-1)) + 1];

// The same item, another share; then the same ids moved to another item or team.
const others = [
  ["share", { ...ids, shareId: "share-2" }],
  ["item", { ...ids, itemId: "item-2" }],
  ["team", { ...ids, teamId: "team-2" }],
].map(([what, c]) => ({ what, record: shareOf(secretOf(teamKey, c), c, `other ${what} nonce`), linkKey: linkOf(secretOf(teamKey, c)) }));

writeVectors("share.v1.json", {
  file: "share.v1",
  covers: "Protocol §4.12 share, §3.5 share secrets, D-71",
  teamKey: hex(teamKey),
  itemKey: hex(itemKey),
  ...ids,
  payload: hex(encode([label("share-secret"), ...context(ids)])),
  shareSecret: hex(secret),
  linkKey,
  manifestHash: hex(manifestHash),
  nonce: hex(fixed("share nonce", 24)),
  record,
  itemRecord,
  part: { ciphertext: hex(part), plaintext: hex(plaintext) },
  derivations: [
    ...others.map(({ what, record: r, linkKey: link }) => ({ name: `another ${what}`, teamKey: hex(teamKey), teamId: r.teamId, itemId: r.itemId, shareId: r.shareId, linkKey: link })),
    ...[["another team key version", fixed("share team key 2", 32), ids], ["ids beyond ASCII", teamKey, { teamId: "équipe", itemId: "élément/1", shareId: "共有" }]]
      .map(([name, key, c]) => ({ name, teamKey: hex(key), ...c, linkKey: linkOf(secretOf(key, c)) })),
  ],
  // Opened with `linkKey` and `itemRecord` unless the case names its own; always with the ids above.
  refused: [
    ...others.map(({ what, record: r }) => ({ name: `record of another ${what}`, record: r, error: "TRUST_FAILURE", reason: "context_mismatch" })),
    ...others.map(({ what, record: r, linkKey: link }) => ({ name: `record and link of another ${what}, under these ids`, record: { ...r, ...ids }, linkKey: link, error: "DECRYPTION_FAILED" })),
    { name: "link of another share", record, linkKey: others[0].linkKey, error: "DECRYPTION_FAILED" },
    { name: "another manifest under the item key", record, itemRecord: { ...itemRecord, wrappedManifest: wrappedJson(forgedManifest) }, error: "DECRYPTION_FAILED" },
    { name: "share that binds no manifest", record: { ...record, wrappedItemKey: wrappedJson(wrapWith(secret, fixed("unbound share nonce", 24), "share-item-key", context(ids), itemKey)) }, error: "DECRYPTION_FAILED" },
    { name: "item record of another item", record, itemRecord: { ...itemRecord, itemId: "item-2" }, error: "TRUST_FAILURE", reason: "context_mismatch" },
    { name: "wrapped key of 31 bytes", record: shareOf(secret, ids, "short key nonce", itemKey.slice(0, 31)), error: "DECRYPTION_FAILED" },
    { name: "wrapped key of 33 bytes", record: shareOf(secret, ids, "long key nonce", new Uint8Array([...itemKey, 0])), error: "MALFORMED_RECORD" },
    { name: "nonce of 23 bytes", record: { ...record, wrappedItemKey: shortNonce }, error: "MALFORMED_RECORD" },
    { name: "missing field", record: withoutKey, error: "MALFORMED_RECORD" },
    { name: "unknown field", record: { ...record, createdAt }, error: "MALFORMED_RECORD" },
    { name: "record of another type", record: { ...record, type: "item" }, error: "MALFORMED_RECORD" },
    { name: "unknown record version", record: { ...record, v: 2 }, error: "UNSUPPORTED_VERSION" },
    { name: "unknown suite", record: { ...record, suite: "cc0" }, error: "UNSUPPORTED_VERSION" },
    { name: "item key given as a share secret", record, linkKey: "1" + b64u(itemKey), error: "UNSUPPORTED_VERSION" },
    { name: "unknown prefix", record, linkKey: "3" + b64u(secret), error: "UNSUPPORTED_VERSION" },
    { name: "secret of 31 bytes", record, linkKey: "2" + b64u(secret.slice(0, 31)), error: "MALFORMED_RECORD" },
    { name: "secret of 33 bytes", record, linkKey: "2" + b64u(new Uint8Array([...secret, 0])), error: "MALFORMED_RECORD" },
    { name: "secret with its unused last bits set", record, linkKey: trailingBits, error: "MALFORMED_RECORD" },
    { name: "secret in the standard base64 alphabet", record, linkKey: "2+" + linkKey.slice(2), error: "MALFORMED_RECORD" },
    { name: "padded secret", record, linkKey: linkKey + "=", error: "MALFORMED_RECORD" },
    { name: "empty link value", record, linkKey: "", error: "MALFORMED_RECORD" },
  ],
});
