/**
 * SP-01: The server never holds a key that opens items.
 * SP-01: a draft is closed while it seals (review 063 B); a stream never starts once its draft is discarded (review 065 B).
 * SP-01: `close()` while a write awaits its team key never stores a record under a wiped key (review 067 B).
 * Threats: TH-01, TH-29.
 */
import { vaultInternals } from "../../src/account/vault.js";
import { sessionInternals } from "../../src/team/session.js";
import { describe, expect, it } from "vitest";
import { decodeLinkKey } from "../../src/encoding/link.js";
import { bundleOf } from "../support/forge.js";
import { outsider } from "../support/link-client.js";
import { ContentStore } from "../support/content-store.js";
import { team, keysHandle } from "../support/teams.js";
import { replacePhrase } from "../support/fixtures.js";
import { openItemKey, parseItem } from "../../src/records/item.js";
import { openInboxKey, parseInbox } from "../../src/records/inbox.js";

/** Lets `depth` microtasks run. */
async function ticks(depth: number): Promise<void> {
  for (let i = 0; i < depth; i++) await Promise.resolve();
}

const text = (s: string) => new TextEncoder().encode(s);

/** Whether `needle` appears in what was stored, raw or as base64url or hex text inside records. */
function contains(stored: { records: unknown[]; parts: Uint8Array[] }, needle: Uint8Array): boolean {
  const json = JSON.stringify(stored.records);
  if (json.includes(Buffer.from(needle).toString("base64url")) || json.includes(Buffer.from(needle).toString("hex"))) return true;
  return stored.parts.some((part) => Buffer.from(part).includes(Buffer.from(needle)));
}

describe("SP-01: no key that opens items, and no plaintext, in the key store or the content storage", () => {
  it("after every kind of operation", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const alice = members.alice!;
    const content = new ContentStore();
    const plaintexts = [text("item content: the secret"), text("submission: also secret"), text("meta stays secret")];
    const draft = aliceTeam.beginItem();
    content.put("item-1", 0, draft.addPart(plaintexts[0]!, { meta: plaintexts[2]! }));
    await draft.seal("item-1");
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const sender = (await outsider()).beginSubmission(linkKey, "team-1", "inbox-1");
    content.put("sub-1", 0, sender.addPart(plaintexts[1]!));
    content.putRecord("sub-1", await sender.seal("sub-1"));
    await aliceTeam.owner().setOwners(["alice", "bob"], { keep: ["bob"] });
    await members.bob!.vault.rekey("team-1");
    await aliceTeam.owner().rotate({ keep: ["bob"], approve: [await keysHandle(aliceTeam, "bob", 2)] });
    await alice.vault.changePin("2222", { currentPin: "1234" });
    const { recoveryPhrase } = await replacePhrase(alice.vault, { currentPhrase: alice.recoveryPhrase });
    await alice.vault.rotate({ phrase: recoveryPhrase, newPin: "2222" });

    const session = await alice.vault.openTeam("team-1");
    const internals = sessionInternals(session);
    const secrets: Uint8Array[] = [
      ...plaintexts,
      vaultInternals(alice.vault).account().key,
      (await alice.localKeys.getDevice("alice"))!.deviceKey,
      await internals.teamKey(1),
      await internals.teamKey(2),
      await internals.teamKey(3),
      decodeLinkKey(await session.shareLinkKey("item-1")),
    ];
    for (const who of [alice, members.bob!]) {
      const { pairs } = await bundleOf(who.vault);
      secrets.push(pairs.signing.secretKey.subarray(0, 32), pairs.encryption.secretKey);
    }
    const stored = { records: [...w.server.dump(), ...content.all().records], parts: content.all().parts };
    for (const secret of secrets) expect(contains(stored, secret)).toBe(false);
    // The scan does find what is stored: public keys.
    expect(contains(stored, (await bundleOf(alice.vault)).pairs.signing.publicKey)).toBe(true);
  });

  it("a draft sealing is closed: a second seal, a part or a discard never seals under a shared or wiped key (review 063 B)", async () => {
    const { aliceTeam } = await team("bob");
    const content = new ContentStore();
    const draft = aliceTeam.beginItem();
    content.put("x", 0, draft.addPart(text("first")));
    const discarded = aliceTeam.beginItem();
    content.put("z", 0, discarded.addPart(text("kept")));
    const sealing = draft.seal("x");
    const sealingDiscarded = discarded.seal("z");
    expect(() => draft.addPart(text("late"))).toThrow(/being sealed/);
    discarded.discard(); // the key is wiped once the seal ends, not under it
    await expect(draft.seal("y")).rejects.toThrow(/being sealed/);
    await Promise.all([sealing, sealingDiscarded]);
    const item = await aliceTeam.openItem("x");
    expect(new TextDecoder().decode(await item.part(0, content.fetcher("x", 0)))).toBe("first");
    expect(item.parts).toHaveLength(1);
    const other = await aliceTeam.openItem("z");
    expect(new TextDecoder().decode(await other.part(0, content.fetcher("z", 0)))).toBe("kept");
  });

  it("a streamed part not yet read when its draft is discarded never encrypts under the wiped key (review 065 B)", async () => {
    const { aliceTeam } = await team("bob");
    async function* source() {
      yield text("streamed secret");
    }
    const draft = aliceTeam.beginItem();
    const stream = draft.addPartStream(source());
    draft.discard();
    const chunks: Uint8Array[] = [];
    await expect(
      (async () => {
        for await (const chunk of stream) chunks.push(chunk);
      })(),
    ).rejects.toThrow(/sealed or discarded/);
    expect(chunks).toEqual([]);
  });

  it("close() at any point of a seal, an inbox or a rotation never writes under the wiped key (review 067 B)", async () => {
    const { members, aliceTeam } = await team("bob");
    const alice = members.alice!;
    const content = new ContentStore();
    const before = aliceTeam.beginItem();
    content.put("before", 0, before.addPart(text("history")));
    await before.seal("before");
    const zeros = new Uint8Array(32);
    for (let depth = 0; depth < 40; depth++) {
      const session = await alice.vault.openTeam("team-1");
      const draft = session.beginItem();
      draft.addPart(text("secret"));
      const seal = draft.seal(`item-${depth}`).then(() => true, () => false);
      const inbox = session.createInbox(`inbox-${depth}`).then(() => true, () => false);
      await ticks(depth);
      session.close();
      if (await seal) {
        const item = parseItem(await alice.store.get({ type: "item", teamId: "team-1", itemId: `item-${depth}` }), { teamId: "team-1", itemId: `item-${depth}` });
        expect(() => openItemKey(item, zeros)).toThrow();
        expect(openItemKey(item, await keyOf(aliceTeam, item.teamKeyVersion))).toHaveLength(32);
      }
      if (await inbox) {
        const record = parseInbox(await alice.store.get({ type: "inbox", teamId: "team-1", inboxId: `inbox-${depth}` }), { teamId: "team-1", inboxId: `inbox-${depth}` });
        expect(() => openInboxKey(record, zeros)).toThrow();
      }
    }
    for (let depth = 0; depth < 40; depth++) {
      const session = await alice.vault.openTeam("team-1");
      const rotation = session.owner().rotate({ keep: ["bob"] }).then(() => true, () => false);
      await ticks(depth);
      session.close();
      await rotation;
    }
    // bob, who holds only the newest version, walks back through every link to the item made first.
    const bob = await members.bob!.vault.openTeam("team-1");
    const item = await bob.openItem("before");
    expect(new TextDecoder().decode(await item.part(0, content.fetcher("before", 0)))).toBe("history");
  }, 120000);
});

/** A copy of a team key, from a session that stays open. */
async function keyOf(session: Awaited<ReturnType<typeof team>>["aliceTeam"], version: number): Promise<Uint8Array> {
  return sessionInternals(session).teamKey(version);
}
