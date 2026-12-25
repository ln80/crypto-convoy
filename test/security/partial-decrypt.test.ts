/**
 * SP-18: Invalid input fails before crypto, and decryption never returns partial data.
 * Threats: TH-25.
 */
import sodium from "libsodium-wrappers-sumo";
import { describe, expect, it } from "vitest";
import { streamDecrypt, streamDecryptChunks, streamEncrypt } from "../../src/blocks/stream.js";
import { string } from "../../src/encoding/canonical.js";
import { labelled } from "../../src/encoding/labels.js";
import { createVault } from "../../src/account/vault.js";
import { createLinkClient } from "../../src/content/link-client.js";
import { createTeamKeyReceiver } from "../../src/team/receiver.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { FAST } from "../support/fixtures.js";
import { ContentStore } from "../support/content-store.js";
import { servedKey } from "../support/link-client.js";
import { team } from "../support/teams.js";

const CHUNK = cc1.sizes.streamChunk;
const key = cc1.randomBytes(32);
const context = [string("team-1"), string("item-1")];
const ad = labelled(cc1, "item-part", ...context);
const failed = expect.objectContaining({ code: "DECRYPTION_FAILED" });

/** A stream with chosen tags, built with raw libsodium to produce what the library never writes. */
function craft(chunks: [Uint8Array, number][]): Uint8Array {
  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const parts = [header, ...chunks.map(([m, tag]) => sodium.crypto_secretstream_xchacha20poly1305_push(state, m, ad, tag))];
  return new Uint8Array(Buffer.concat(parts));
}
const { TAG_MESSAGE: MESSAGE, TAG_FINAL: FINAL } = {
  TAG_MESSAGE: sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
  TAG_FINAL: sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
};
const full = new Uint8Array(CHUNK).fill(7);

describe("SP-18: buffered stream decryption is all or nothing", () => {
  const twoChunks = streamEncrypt(cc1, key, "item-part", context, new Uint8Array(CHUNK + 10)).ciphertext;

  it.each([
    ["the header only", twoChunks.subarray(0, 24)],
    ["nothing", new Uint8Array(0)],
    ["one byte cut from the end", twoChunks.subarray(0, -1)],
    ["the final chunk dropped", twoChunks.subarray(0, 24 + CHUNK + 17)],
    ["a 16-byte final piece", twoChunks.subarray(0, twoChunks.length - 11)],
    ["a trailing byte", new Uint8Array([...twoChunks, 0])],
  ])("refuses %s", (_, ciphertext) => {
    expect(() => streamDecrypt(cc1, key, "item-part", context, ciphertext)).toThrow(failed);
  });

  it("refuses a stream without a FINAL tag", () => {
    expect(() => streamDecrypt(cc1, key, "item-part", context, craft([[full, MESSAGE], [full, MESSAGE]]))).toThrow(failed);
  });

  it("refuses a FINAL tag before the end", () => {
    expect(() => streamDecrypt(cc1, key, "item-part", context, craft([[full, FINAL], [new Uint8Array(3), FINAL]]))).toThrow(failed);
  });

  it("refuses a short non-final chunk", () => {
    expect(() => streamDecrypt(cc1, key, "item-part", context, craft([[new Uint8Array(10), MESSAGE], [new Uint8Array(10), FINAL]]))).toThrow(failed);
  });

  it.each([
    ["PUSH", sodium.crypto_secretstream_xchacha20poly1305_TAG_PUSH],
    ["REKEY", sodium.crypto_secretstream_xchacha20poly1305_TAG_REKEY],
  ])("refuses a %s tag", (_, tag) => {
    expect(() => streamDecrypt(cc1, key, "item-part", context, craft([[new Uint8Array(5), tag]]))).toThrow(failed);
  });

  it("refuses the right stream under another context", () => {
    const ciphertext = streamEncrypt(cc1, key, "item-part", context, new Uint8Array(5)).ciphertext;
    expect(() => streamDecrypt(cc1, key, "item-part", [string("team-1"), string("item-2")], ciphertext)).toThrow(failed);
    expect(() => streamDecrypt(cc1, key, "submission-part", context, ciphertext)).toThrow(failed);
  });
});

describe("SP-18: the streaming read yields only authenticated chunks and ends with an error", () => {
  const plaintext = new Uint8Array(2 * CHUNK + 5).fill(1);
  const { ciphertext, hash } = streamEncrypt(cc1, key, "item-part", context, plaintext);
  async function* source(bytes: Uint8Array) {
    for (let offset = 0; offset < bytes.length; offset += 65536) yield bytes.subarray(offset, offset + 65536);
  }
  async function collect(bytes: Uint8Array, expected = { size: ciphertext.length, hash }) {
    const received: Uint8Array[] = [];
    let error: unknown;
    try {
      for await (const chunk of streamDecryptChunks(cc1, key, "item-part", context, source(bytes), expected)) received.push(chunk);
    } catch (e) {
      error = e;
    }
    return { received, error };
  }

  it("delivers everything for an intact stream", async () => {
    const { received, error } = await collect(ciphertext);
    expect(error).toBeUndefined();
    expect(received.map((c) => c.length)).toEqual([CHUNK, CHUNK, 5]);
  });

  it("ends with DECRYPTION_FAILED when the last chunk is missing", async () => {
    const { received, error } = await collect(ciphertext.subarray(0, 24 + 2 * (CHUNK + 17)));
    expect(error).toEqual(failed);
    expect(received.every((c) => c.length === CHUNK)).toBe(true);
  });

  it("never releases the final chunk when the hash differs from the manifest", async () => {
    const { received, error } = await collect(ciphertext, { size: ciphertext.length, hash: new Uint8Array(32) });
    expect(error).toEqual(failed);
    expect(received).toHaveLength(2);
  });

  it("stops as soon as the data exceeds the manifest size", async () => {
    const { received, error } = await collect(ciphertext, { size: 100, hash });
    expect(error).toEqual(failed);
    expect(received).toHaveLength(0);
  });
});

describe("SP-18: the buffered API refuses oversized parts before downloading", () => {
  it("never calls the fetcher of a part whose manifest size exceeds maxBufferedSize", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const content = new ContentStore();
    const draft = aliceTeam.beginItem();
    content.put("big", 0, draft.addPart(new Uint8Array(2000)));
    await draft.seal("big");

    const small = await createVault(
      { store: w.server.as("bob"), oprf: w.oprf, deviceKeys: members.bob!.localKeys, anchors: members.bob!.localKeys, clock: w.clock, settings: { ...FAST, maxBufferedSize: 1000, oprf: await w.oprf.clientSettings() } },
      "bob",
    );
    await small.unlock();
    const opened = await (await small.openTeam("team-1")).openItem("big");
    const calls: string[] = [];
    await expect(opened.part(0, content.fetcher("big", 0, calls))).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    expect(calls).toEqual([]);

    let total = 0;
    for await (const chunk of opened.partStream(0, content.fetcher("big", 0, calls))) total += chunk.length;
    expect(total).toBe(2000);
  });

  it("a streamed source longer than its manifest entry is refused while buffering", async () => {
    const { aliceTeam } = await team();
    const content = new ContentStore();
    const draft = aliceTeam.beginItem();
    content.put("i", 0, draft.addPart(new Uint8Array(10)));
    await draft.seal("i");
    const opened = await aliceTeam.openItem("i");
    async function* tooLong() {
      yield content.get("i", 0);
      yield new Uint8Array(1);
    }
    await expect(opened.part(0, tooLong())).rejects.toEqual(failed);
  });
});

describe("SP-18: one encoding per stream (review 052 D)", () => {
  it("an empty FINAL after a full chunk is refused, buffered and streamed", async () => {
    const full = new Uint8Array(CHUNK).fill(7);
    const ciphertext = craft([[full, sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE], [new Uint8Array(0), sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL]]);
    expect(() => streamDecrypt(cc1, key, "item-part", context, ciphertext)).toThrow(failed);
    const hash = cc1.hash(ciphertext);
    async function* source() {
      yield ciphertext;
    }
    await expect(async () => {
      for await (const _ of streamDecryptChunks(cc1, key, "item-part", context, source(), { size: ciphertext.length, hash })) void _;
    }).rejects.toEqual(failed);
  });
});

describe("SP-18: an id no reader accepts is refused before anything is written (review 049 E, F)", () => {
  const malformedRecord = expect.objectContaining({ code: "MALFORMED_RECORD" });
  const long = "x".repeat(129);

  it("vaults, teams and receivers refuse an invalid id", async () => {
    const { w, members } = await team();
    const alice = members.alice!;
    await expect(createVault({ store: alice.store, oprf: w.oprf, deviceKeys: alice.localKeys, anchors: alice.localKeys, settings: { ...FAST, oprf: await w.oprf.clientSettings() } }, "")).rejects.toEqual(malformedRecord);
    for (const id of [long, "a\0b", ""]) {
      await expect(alice.vault.createTeam(id)).rejects.toEqual(malformedRecord);
      await expect(alice.vault.joinTeam(id)).rejects.toEqual(malformedRecord);
    }
    expect(await alice.store.get({ type: "team-key-version", teamId: long, version: 1 })).toBeNull();
    await expect(createTeamKeyReceiver("alice", long)).rejects.toEqual(malformedRecord);
  });

  it("an item, an inbox or a submission sealed with an invalid id writes nothing, and the draft can still be sealed", async () => {
    const { aliceTeam } = await team();
    const draft = aliceTeam.beginItem();
    draft.addPart(new TextEncoder().encode("hello"));
    await expect(draft.seal(long)).rejects.toEqual(malformedRecord);
    await draft.seal("item-1");
    expect(await aliceTeam.openItem("item-1")).toBeDefined();
    await expect(aliceTeam.createInbox("a\0b")).rejects.toEqual(malformedRecord);
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const client = await createLinkClient();
    expect(() => client.beginSubmission(linkKey, "team-1", long, "x")).toThrow(malformedRecord);
    const submission = client.beginSubmission(linkKey, "team-1", "inbox-1", await servedKey(aliceTeam, "inbox-1"));
    submission.addPart(new TextEncoder().encode("hello"));
    await expect(submission.seal(long)).rejects.toEqual(malformedRecord);
    expect(await submission.seal("sub-1")).toBeDefined();
  });

  it("a list entry that isn't a record is left out: never a crash, never a block (D-23, D-58)", async () => {
    const { w } = await team();
    const dave = await w.account("dave");
    dave.store.addToList({ type: "member-keys", teamId: "team-1" }, null);
    await dave.vault.joinTeam("team-1");
    expect(await dave.store.get({ type: "member-keys", teamId: "team-1", accountId: "dave", memberKeysVersion: 1 })).not.toBeNull();
  });

  it("a record listed far above an account's consecutive versions is left out and blocks nothing (review 052 C)", async () => {
    const { w, members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    const squat = { ...(await bob.store.get({ type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 1 }) as object), memberKeysVersion: 2 ** 32 - 1 };
    bob.store.addToList({ type: "member-keys", teamId: "team-1" }, squat);
    members.alice!.store.addToList({ type: "member-keys", teamId: "team-1" }, squat);
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    expect(await bob.store.get({ type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 })).not.toBeNull();
    const request = (await aliceTeam.owner().overview(["alice", "bob"])).accounts.find((a) => a.accountId === "bob")!;
    expect(request.keys?.memberKeysVersion).toBe(2);
    // The same squat before a join blocks nothing either.
    const dave = await w.account("dave");
    dave.store.addToList({ type: "member-keys", teamId: "team-1" }, { ...squat, accountId: "dave" });
    await dave.vault.joinTeam("team-1");
  });
});
