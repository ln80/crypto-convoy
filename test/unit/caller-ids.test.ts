/** A bad id the caller gives a reader is `MALFORMED_RECORD`, before the store is asked (§9, review 073 G). */
import { describe, expect, it, vi } from "vitest";
import { team } from "../support/teams.js";
import { outsider } from "../support/link-client.js";
import { sampleRecords } from "../support/records.js";
import { ContentStore } from "../support/content-store.js";

const BAD = ["x".repeat(200), "a\0b", ""];
const malformed = expect.objectContaining({ code: "MALFORMED_RECORD" });

describe("readers check the ids they are given", () => {
  it("openItem, shareItem, shareLinkKey, inboxLinkKey, replaceInbox and openSubmission", async () => {
    const { aliceTeam, members } = await team();
    const store = members.alice!.store;
    const content = new ContentStore();
    const draft = aliceTeam.beginItem();
    content.put("item-1", 0, draft.addPart(new TextEncoder().encode("x")));
    await draft.seal("item-1");
    await aliceTeam.createInbox("inbox-1");
    const get = vi.spyOn(store, "get");
    for (const id of BAD) {
      get.mockClear();
      await expect(aliceTeam.openItem(id)).rejects.toEqual(malformed);
      await expect(aliceTeam.shareLinkKey(id)).rejects.toEqual(malformed);
      await expect(aliceTeam.shareItem(id, "share-1")).rejects.toEqual(malformed);
      await expect(aliceTeam.inboxLinkKey(id)).rejects.toEqual(malformed);
      await expect(aliceTeam.replaceInbox(id, "inbox-2")).rejects.toEqual(malformed);
      await expect(aliceTeam.openSubmission(id, "sub-1", {})).rejects.toEqual(malformed);
      await expect(aliceTeam.openSubmission("inbox-1", id, {})).rejects.toEqual(malformed);
      const asked = get.mock.calls.map(([key]) => key as { itemId?: string; inboxId?: string });
      expect(asked.filter((k) => k.itemId === id || k.inboxId === id)).toEqual([]);
    }
    get.mockClear();
    for (const id of BAD) await expect(aliceTeam.shareItem("item-1", id)).rejects.toEqual(malformed);
    expect(get).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });

  it("openSharedItem", async () => {
    const client = await outsider();
    const key = "1" + "A".repeat(43);
    for (const id of BAD) {
      expect(() => client.openSharedItem(key, id, "item-1", {})).toThrow(malformed);
      expect(() => client.openSharedItem(key, "team-1", id, {})).toThrow(malformed);
    }
  });

  it("openShare: a bad id is never a context mismatch with valid records", async () => {
    const client = await outsider();
    const { share, item } = sampleRecords().records;
    const secret = "2" + "A".repeat(43);
    for (const id of BAD) {
      expect(() => client.openShare(secret, id, "item-1", "share-1", share, item)).toThrow(malformed);
      expect(() => client.openShare(secret, "team-1", id, "share-1", share, item)).toThrow(malformed);
      expect(() => client.openShare(secret, "team-1", "item-1", id, share, item)).toThrow(malformed);
    }
  });
});
