// share.v1.json: a link share's derived secret, record and link value (§3.5, §4.12), with refused cases.
import { b64u, blake, encode, fixed, hex, label, listOf, sodium, wrapWith, wrappedHashOf, wrappedJson, writeVectors } from "./common.mjs";

const ids = { teamId: "team-1", itemId: "item-1", shareId: "share-1" };
const teamKey = fixed("share team key", 32);
const itemKey = fixed("share item key", 32);
const context = ({ teamId, itemId, shareId }) => [["string", teamId], ["string", itemId], ["string", shareId]];

const secretOf = (key, c) => sodium.crypto_generichash(32, encode([label("share-secret"), ...context(c)]), key);
const linkOf = (secret) => "2" + b64u(secret);
const shareOf = (secret, c, nonce, plaintext = itemKey) => ({
  v: 1, suite: "cc1", type: "share", ...c,
  wrappedItemKey: wrappedJson(wrapWith(secret, fixed(nonce, 24), "share-item-key", context(c), plaintext)),
});

// The item the share opens, with one part.
const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(itemKey);
const plaintext = new TextEncoder().encode("hello, client");
const part = new Uint8Array(Buffer.concat([header, sodium.crypto_secretstream_xchacha20poly1305_push(
  state, plaintext, encode([label("item-part"), ["u32", 0]]), sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
)]));
const manifest = encode([listOf([[["u32", 0], ["u64", part.length], ["bytes", hex(blake(part))], ["bytes", ""]]])]);
const itemIds = [["string", ids.teamId], ["string", ids.itemId]];
const wrappedManifest = wrapWith(itemKey, fixed("share manifest nonce", 24), "item-manifest", itemIds, manifest);
const createdAt = 1_700_000_600;
const wrappedItemKey = wrapWith(teamKey, fixed("share item key nonce", 24), "item-key", [
  ...itemIds, ["u32", 1], ["string", "alice"], ["u64", createdAt], ["bytes", hex(wrappedHashOf(wrappedManifest))],
], itemKey);
const itemRecord = {
  v: 1, suite: "cc1", type: "item", teamId: ids.teamId, itemId: ids.itemId, teamKeyVersion: 1, createdBy: "alice", createdAt,
  wrappedManifest: wrappedJson(wrappedManifest), wrappedItemKey: wrappedJson(wrappedItemKey),
};

const secret = secretOf(teamKey, ids);
const linkKey = linkOf(secret);
const record = shareOf(secret, ids, "share nonce");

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
  nonce: hex(fixed("share nonce", 24)),
  record,
  itemRecord,
  part: { ciphertext: hex(part), plaintext: hex(plaintext) },
  derivations: [
    ...others.map(({ what, record: r, linkKey: link }) => ({ name: `another ${what}`, teamKey: hex(teamKey), teamId: r.teamId, itemId: r.itemId, shareId: r.shareId, linkKey: link })),
    ...[["another team key version", fixed("share team key 2", 32), ids], ["ids beyond ASCII", teamKey, { teamId: "équipe", itemId: "élément/1", shareId: "共有" }]]
      .map(([name, key, c]) => ({ name, teamKey: hex(key), ...c, linkKey: linkOf(secretOf(key, c)) })),
  ],
  // Opened with `linkKey` unless the case names its own; always with the ids above.
  refused: [
    ...others.map(({ what, record: r }) => ({ name: `record of another ${what}`, record: r, error: "TRUST_FAILURE", reason: "context_mismatch" })),
    ...others.map(({ what, record: r, linkKey: link }) => ({ name: `record and link of another ${what}, under these ids`, record: { ...r, ...ids }, linkKey: link, error: "DECRYPTION_FAILED" })),
    { name: "link of another share", record, linkKey: others[0].linkKey, error: "DECRYPTION_FAILED" },
    { name: "wrapped key of 31 bytes", record: shareOf(secret, ids, "short key nonce", itemKey.slice(0, 31)), error: "DECRYPTION_FAILED" },
    { name: "wrapped key of 33 bytes", record: shareOf(secret, ids, "long key nonce", new Uint8Array([...itemKey, 0])), error: "MALFORMED_RECORD" },
    { name: "item key given as a share secret", record, linkKey: "1" + b64u(itemKey), error: "UNSUPPORTED_VERSION" },
    { name: "unknown prefix", record, linkKey: "3" + b64u(secret), error: "UNSUPPORTED_VERSION" },
    { name: "secret of 31 bytes", record, linkKey: "2" + b64u(secret.slice(0, 31)), error: "MALFORMED_RECORD" },
    { name: "secret of 33 bytes", record, linkKey: "2" + b64u(new Uint8Array([...secret, 0])), error: "MALFORMED_RECORD" },
    { name: "padded secret", record, linkKey: linkKey + "=", error: "MALFORMED_RECORD" },
    { name: "empty link value", record, linkKey: "", error: "MALFORMED_RECORD" },
  ],
});
