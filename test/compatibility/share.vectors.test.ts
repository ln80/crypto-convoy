/**
 * Replay of share.v1.json (§3.5, §4.12, D-71).
 * SP-27: each share has its own secret.
 * SP-03: moved or tampered shares fail. SP-17: a share secret and an item key are never taken for each other.
 */
import { describe, expect, it } from "vitest";
import { decodeLinkKey, decodeShareSecret, encodeShareSecret } from "../../src/encoding/link.js";
import { parseItem } from "../../src/records/item.js";
import { createShare, openShareKey, parseShare, shareSecret, shareToJson } from "../../src/records/share.js";
import { wrappedHash } from "../../src/blocks/wrap.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { outsider } from "../support/link-client.js";
import { loadVectors, tohex, unhex, withRandom } from "../support/vectors.js";

interface Ids {
  teamId: string;
  itemId: string;
  shareId: string;
}
interface Shares extends Ids {
  teamKey: string;
  itemKey: string;
  shareSecret: string;
  linkKey: string;
  manifestHash: string;
  nonce: string;
  record: Record<string, unknown>;
  itemRecord: Record<string, unknown>;
  part: { ciphertext: string; plaintext: string };
  derivations: (Ids & { name: string; teamKey: string; linkKey: string })[];
  refused: { name: string; record: Record<string, unknown>; itemRecord?: Record<string, unknown>; linkKey?: string; error: string; reason?: string }[];
}

const v = loadVectors<Shares>("share.v1.json");
const ids: Ids = { teamId: v.teamId, itemId: v.itemId, shareId: v.shareId };
const item = parseItem(v.itemRecord, { teamId: v.teamId, itemId: v.itemId });

describe("share.v1", () => {
  it("derives the secret, and encodes and decodes the link value", () => {
    const secret = shareSecret(cc1, unhex(v.teamKey), ids);
    expect(tohex(secret)).toBe(v.shareSecret);
    expect(encodeShareSecret(secret)).toBe(v.linkKey);
    expect(v.linkKey).toHaveLength(44);
    expect(tohex(decodeShareSecret(v.linkKey))).toBe(v.shareSecret);
  });

  it.each(v.derivations)("derives another secret for $name", ({ teamKey, teamId, itemId, shareId, linkKey }) => {
    expect(encodeShareSecret(shareSecret(cc1, unhex(teamKey), { teamId, itemId, shareId }))).toBe(linkKey);
    expect(linkKey).not.toBe(v.linkKey);
  });

  it("builds the same record from the same nonce, and opens it", () => {
    const built = createShare(withRandom(cc1, unhex(v.nonce)), ids, unhex(v.shareSecret), unhex(v.itemKey), item);
    expect(tohex(wrappedHash(cc1, item.wrappedManifest))).toBe(v.manifestHash);
    expect(shareToJson(built)).toEqual(v.record);
    expect(tohex(openShareKey(parseShare(v.record, ids), unhex(v.shareSecret), item))).toBe(v.itemKey);
  });

  it("opens the item from the link and the two records", async () => {
    const opened = (await outsider()).openShare(v.linkKey, v.teamId, v.itemId, v.shareId, v.record, v.itemRecord);
    expect(tohex(await opened.part(0, unhex(v.part.ciphertext)))).toBe(v.part.plaintext);
  });

  it.each(v.refused)("refuses $name with $error", async ({ record, itemRecord, linkKey, error, reason }) => {
    const client = await outsider();
    expect(() => client.openShare(linkKey ?? v.linkKey, v.teamId, v.itemId, v.shareId, record, itemRecord ?? v.itemRecord)).toThrow(
      expect.objectContaining(reason ? { code: error, reason } : { code: error }),
    );
  });

  it("a wrapped key of the wrong length is refused before it is used", () => {
    const { record } = v.refused.find((c) => c.name === "wrapped key of 31 bytes")!;
    expect(() => openShareKey(parseShare(record, ids), unhex(v.shareSecret), item)).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("SP-17: a share secret is refused as an item key or an inbox key", async () => {
    const client = await outsider();
    const unsupported = expect.objectContaining({ code: "UNSUPPORTED_VERSION" });
    expect(() => decodeLinkKey(v.linkKey)).toThrow(unsupported);
    expect(() => client.openSharedItem(v.linkKey, v.teamId, v.itemId, v.itemRecord)).toThrow(unsupported);
    expect(() => client.beginSubmission(v.linkKey, v.teamId, "inbox-1")).toThrow(unsupported);
  });
});
