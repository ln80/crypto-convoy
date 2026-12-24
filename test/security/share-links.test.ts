/**
 * SP-27: A destroyed share's link opens nothing (D-71).
 * SP-03: a share moved to another item, share or team fails to open.
 * SP-18: a failed open leaves no key behind.
 * Threats: TH-23.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { wrap } from "../../src/blocks/wrap.js";
import { string } from "../../src/encoding/canonical.js";
import { b64 } from "../../src/encoding/json.js";
import { decodeShareSecret, encodeLinkKey, encodeShareSecret } from "../../src/encoding/link.js";
import { encryptItemPart, parseItem } from "../../src/records/item.js";
import { encodeManifest } from "../../src/records/manifest.js";
import { createShare, openShareKey, shareSecret, shareToJson } from "../../src/records/share.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { sessionInternals, type TeamSession } from "../../src/team/session.js";
import { ContentStore, addParts, read } from "../support/content-store.js";
import { outsider } from "../support/link-client.js";
import { keysHandle, team } from "../support/teams.js";

const T = "team-1";
const failed = expect.objectContaining({ code: "DECRYPTION_FAILED" });
const mismatch = expect.objectContaining({ code: "TRUST_FAILURE", reason: "context_mismatch" });

afterEach(() => void vi.restoreAllMocks());

async function share(session: TeamSession, itemId: string, shareId: string) {
  const { linkKey, shareRecord } = await session.shareItem(itemId, shareId);
  return { link: linkKey, record: shareRecord };
}

async function shared() {
  const t = await team("bob");
  const content = new ContentStore();
  for (const id of ["item-1", "item-2"]) await addParts(t.aliceTeam.beginItem(), content, id, [`content of ${id}`]).seal(id);
  const recordOf = (itemId: string) => t.members.alice!.store.get({ type: "item", teamId: T, itemId });
  const item1 = await recordOf("item-1");
  const item2 = await recordOf("item-2");
  return {
    ...t, content, item1, item2,
    email: await share(t.aliceTeam, "item-1", "email"),
    embed: await share(t.aliceTeam, "item-1", "embed"),
    other: await share(t.aliceTeam, "item-2", "email"),
    client: await outsider(),
  };
}

describe("SP-27: each share is its own link", () => {
  it("two shares of one item open it, with different links and no item key in either", async () => {
    const { client, item1, email, embed, content, aliceTeam } = await shared();
    for (const [id, s] of [["email", email], ["embed", embed]] as const) {
      const opened = client.openShare(s.link, T, "item-1", id, s.record, item1);
      expect(read(await opened.part(0, content.get("item-1", 0)))).toBe("content of item-1");
    }
    expect(email.link).not.toBe(embed.link);
    const itemKey = (await aliceTeam.shareLinkKey("item-1")).slice(1);
    for (const s of [email, embed]) expect(s.link + JSON.stringify(s.record)).not.toContain(itemKey);
  });

  it("once its record is destroyed, a link opens nothing with every other record, whatever ids they are given", async () => {
    const { client, item1, item2, email, embed, other } = await shared();
    // `email` is destroyed; its link meets everything else the server holds, relabelled or not.
    for (const record of [embed.record, other.record]) {
      for (const [itemId, itemRecord] of [["item-1", item1], ["item-2", item2]] as const) {
        for (const shareId of ["email", "embed"]) {
          const relabelled = { ...record, itemId, shareId };
          expect(() => client.openShare(email.link, T, itemId, shareId, relabelled, itemRecord)).toThrow(failed);
        }
      }
    }
    // Nor does its secret open the item as an item key would.
    expect(() => client.openSharedItem("1" + email.link.slice(1), T, "item-1", item1)).toThrow(failed);
    // The other share still opens.
    expect(client.openShare(embed.link, T, "item-1", "embed", embed.record, item1).parts).toHaveLength(1);
  });

  it("showing a link again gives the same link, and either record opens with it", async () => {
    const { client, item1, email, members } = await shared();
    const again = await share(await members.bob!.vault.openTeam(T), "item-1", "email");
    expect(again.link).toBe(email.link);
    expect(again.record).not.toEqual(email.record);
    expect(client.openShare(email.link, T, "item-1", "email", again.record, item1).parts).toHaveLength(1);
  });

  it("a link of the older form keeps opening the item", async () => {
    const { client, item1, aliceTeam, content } = await shared();
    const opened = client.openSharedItem(await aliceTeam.shareLinkKey("item-1"), T, "item-1", item1);
    expect(read(await opened.part(0, content.get("item-1", 0)))).toBe("content of item-1");
  });
});

describe("shareItem (§7.3)", () => {
  it("writes nothing to the key store, and asks it for the item record only", async () => {
    const { aliceTeam, members } = await shared();
    const { store } = members.alice!;
    const commit = vi.spyOn(store, "commit");
    const get = vi.spyOn(store, "get");
    await aliceTeam.shareItem("item-1", "new");
    expect(commit).not.toHaveBeenCalled();
    expect(get.mock.calls).toEqual([[{ type: "item", teamId: T, itemId: "item-1" }]]);
  });

  it("gives the same link after a rotation, to a member who joined since", async () => {
    const { aliceTeam, w, client, item1, email } = await shared();
    const carol = await w.account("carol");
    await carol.vault.joinTeam(T);
    await aliceTeam.owner().approve([await keysHandle(aliceTeam, "carol", 1)]);
    const session = await carol.vault.openTeam(T);
    expect(session.currentVersion).toBeGreaterThan((item1 as { teamKeyVersion: number }).teamKeyVersion);
    const again = await share(session, "item-1", "email");
    expect(again.link).toBe(email.link);
    expect(client.openShare(email.link, T, "item-1", "email", again.record, item1).parts).toHaveLength(1);
  });

  it("gives the same link after the library's current suite changes (review 092 A)", async () => {
    const { aliceTeam, client, item1, email } = await shared();
    const { ports } = sessionInternals(aliceTeam);
    const next = { ...cc1, keyedHash: (key: Uint8Array, message: Uint8Array) => cc1.keyedHash(key, Uint8Array.of(1, ...message)) };
    (ports as { suite: typeof cc1 }).suite = next;
    const again = await share(aliceTeam, "item-1", "email");
    expect(again.link).toBe(email.link);
    client.openShare(again.link, T, "item-1", "email", email.record, item1).close();
  });

  it("needs the team key of the item's version", async () => {
    const { aliceTeam, w } = await shared();
    const carol = await w.account("carol");
    await carol.vault.joinTeam(T);
    await expect((await carol.vault.openTeam(T)).shareItem("item-1", "x")).rejects.toEqual(expect.objectContaining({ code: "NOT_GRANTED" }));
    await expect(aliceTeam.shareItem("missing", "x")).rejects.toEqual(expect.objectContaining({ code: "STORE_ERROR" }));
  });

  it("refuses an item record the server swapped or changed", async () => {
    const { aliceTeam, members, item1, item2 } = await shared();
    const { store } = members.alice!;
    store.replace({ type: "item", itemId: "item-1" }, item2 as Record<string, unknown>);
    await expect(aliceTeam.shareItem("item-1", "x")).rejects.toEqual(mismatch);
    store.reset().replace({ type: "item", itemId: "item-1" }, { ...(item1 as object), createdBy: "bob" });
    await expect(aliceTeam.shareItem("item-1", "x")).rejects.toEqual(failed);
  });

  it("wipes every key it used", async () => {
    const { aliceTeam } = await shared();
    const hash = vi.spyOn(cc1, "keyedHash");
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    await aliceTeam.shareItem("item-1", "x");
    const [teamKey, secret, itemKey] = [hash.mock.calls[0]![0], hash.mock.results[0]!.value, unwrap.mock.results[0]!.value] as Uint8Array[];
    for (const key of [teamKey, secret, itemKey]) expect(cc1.isZero(key!)).toBe(true);
  });
});

describe("SP-27 Limits", () => {
  it("removing the member who made a link doesn't end it, and they can still compute the item's share links", async () => {
    const { aliceTeam, members, client, item1 } = await shared();
    const bob = await members.bob!.vault.openTeam(T);
    const made = await share(bob, "item-1", "by-bob");
    const kept = await sessionInternals(bob).teamKey((item1 as { teamKeyVersion: number }).teamKeyVersion);
    await aliceTeam.owner().remove(["bob"]);
    expect(client.openShare(made.link, T, "item-1", "by-bob", made.record, item1).parts).toHaveLength(1);
    const later = await share(aliceTeam, "item-1", "after-removal");
    expect(encodeShareSecret(shareSecret(cc1, kept, { teamId: T, itemId: "item-1", shareId: "after-removal" }))).toBe(later.link);
  });

  it("someone who opened a share knows the item key: a link of the older form opens the item without any share", async () => {
    const { client, item1, embed, content } = await shared();
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    client.openShare(embed.link, T, "item-1", "embed", embed.record, item1);
    // The recipient's own code reads the key the first unwrap returned.
    const kept = (unwrap.mock.results[0]!.value as Uint8Array).slice();
    const opened = client.openSharedItem(encodeLinkKey(kept), T, "item-1", item1);
    expect(read(await opened.part(0, content.get("item-1", 0)))).toBe("content of item-1");
  });

  it("a share id used again brings its old link back", async () => {
    const { client, item1, email, aliceTeam } = await shared();
    const reused = await share(aliceTeam, "item-1", "email");
    expect(client.openShare(email.link, T, "item-1", "email", reused.record, item1).parts).toHaveLength(1);
  });
});

describe("TH-23: someone who opened one link, with the server, forges the item for the others (review 092 B)", () => {
  async function forged() {
    const s = await shared();
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    s.client.openShare(s.embed.link, T, "item-1", "embed", s.embed.record, s.item1);
    const itemKey = (unwrap.mock.results[0]!.value as Uint8Array).slice();
    const part = encryptItemPart(cc1, itemKey, 0, new TextEncoder().encode("forged"));
    const manifest = encodeManifest([{ index: 0, ciphertextSize: part.ciphertext.length, ciphertextHash: part.hash, meta: new Uint8Array(0) }]);
    const { nonce, ciphertext } = wrap(cc1, itemKey, "item-manifest", [string(T), string("item-1")], manifest);
    const item = { ...(s.item1 as object), wrappedManifest: { nonce: b64(nonce), ciphertext: b64(ciphertext) } };
    return { ...s, item, part: part.ciphertext };
  }

  it("another share's link refuses it", async () => {
    const { client, item, email } = await forged();
    expect(() => client.openShare(email.link, T, "item-1", "email", email.record, item)).toThrow(failed);
  });

  it("Limit: a link of the older form opens it", async () => {
    const { client, item, part, aliceTeam } = await forged();
    const opened = client.openSharedItem(await aliceTeam.shareLinkKey("item-1"), T, "item-1", item);
    expect(read(await opened.part(0, part))).toBe("forged");
  });
});

describe("SP-03: a share served for another one is refused", () => {
  it("another share, item or team is a context mismatch, before any decryption", async () => {
    const { client, item1, item2, email, embed, other } = await shared();
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    expect(() => client.openShare(email.link, T, "item-1", "email", embed.record, item1)).toThrow(mismatch);
    expect(() => client.openShare(email.link, T, "item-1", "email", other.record, item1)).toThrow(mismatch);
    expect(() => client.openShare(email.link, "team-2", "item-1", "email", email.record, item1)).toThrow(mismatch);
    expect(() => client.openShare(email.link, T, "item-1", "email", email.record, item2)).toThrow(mismatch);
    expect(unwrap).not.toHaveBeenCalled();
  });

  it("a share opens no other item's record under its ids", async () => {
    const { client, item2, email } = await shared();
    expect(() => client.openShare(email.link, T, "item-1", "email", email.record, { ...(item2 as object), itemId: "item-1" })).toThrow(failed);
  });

  it("a changed byte of the wrapped key fails", async () => {
    const { client, item1, email } = await shared();
    const { nonce, ciphertext } = email.record["wrappedItemKey"] as { nonce: string; ciphertext: string };
    const flip = (value: string) => {
      const bytes = Buffer.from(value, "base64url");
      bytes[5]! ^= 1;
      return bytes.toString("base64url");
    };
    for (const wrappedItemKey of [{ nonce: flip(nonce), ciphertext }, { nonce, ciphertext: flip(ciphertext) }]) {
      expect(() => client.openShare(email.link, T, "item-1", "email", { ...email.record, wrappedItemKey }, item1)).toThrow(failed);
    }
  });
});

describe("SP-18: keys don't outlive the call", () => {
  it("the secret is wiped on success and failure; the item key on a failed item, and on close()", async () => {
    const { client, item1, item2, email, embed } = await shared();
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    const secretUsed = () => unwrap.mock.calls[0]![0];
    const itemKey = () => unwrap.mock.results[0]!.value as Uint8Array;

    const opened = client.openShare(email.link, T, "item-1", "email", email.record, item1);
    expect(cc1.isZero(secretUsed())).toBe(true);
    expect(cc1.isZero(itemKey())).toBe(false);
    opened.close();
    expect(cc1.isZero(itemKey())).toBe(true);

    unwrap.mockClear();
    expect(() => client.openShare(embed.link, T, "item-1", "email", email.record, item1)).toThrow(failed);
    expect(cc1.isZero(secretUsed())).toBe(true);

    // A share made over an item whose manifest doesn't open under its key: the item key is unwrapped, then wiped.
    const garbled = { ...(item2 as object), itemId: "item-1" };
    const secret = decodeShareSecret(email.link);
    const ids = { teamId: T, itemId: "item-1", shareId: "email" };
    const over = shareToJson(createShare(cc1, ids, secret, cc1.randomBytes(32), parseItem(garbled, { teamId: T, itemId: "item-1" })));
    unwrap.mockClear();
    expect(() => client.openShare(email.link, T, "item-1", "email", over, garbled)).toThrow(failed);
    expect(unwrap).toHaveBeenCalledTimes(2);
    expect(cc1.isZero(secretUsed())).toBe(true);
    expect(cc1.isZero(itemKey())).toBe(true);
  });

  it("a wrapped key of the wrong length is wiped (review 092 F)", async () => {
    const { item1 } = await shared();
    const item = parseItem(item1, { teamId: T, itemId: "item-1" });
    const secret = cc1.randomBytes(32);
    const record = createShare(cc1, { teamId: T, itemId: "item-1", shareId: "email" }, secret, cc1.randomBytes(31), item);
    const unwrap = vi.spyOn(cc1, "aeadDecrypt");
    expect(() => openShareKey(record, secret, item)).toThrow(failed);
    expect(cc1.isZero(unwrap.mock.results[0]!.value as Uint8Array)).toBe(true);
  });

  it("no secret is derived from a wiped team key, and no wiped item key is shared (review 090 D)", async () => {
    const item = parseItem((await shared()).item1, { teamId: T, itemId: "item-1" });
    const ids = { teamId: T, itemId: "item-1", shareId: "email" };
    expect(() => shareSecret(cc1, new Uint8Array(32), ids)).toThrow(/a key was used after it was wiped/);
    expect(() => createShare(cc1, ids, cc1.randomBytes(32), new Uint8Array(32), item)).toThrow(/a key was used after it was wiped/);
  });
});
