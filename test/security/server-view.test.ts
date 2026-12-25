/**
 * SP-01: The server never holds a key that opens items.
 * SP-01: a draft is closed while it seals (review 063 B); a stream never starts once its draft is discarded (review 065 B).
 * SP-01: `close()` while a write awaits its team key never stores a record under a wiped key (review 067 B).
 * SP-01: `lock()` while a vault call runs never wraps keys under a wiped account key (review 069 A); a part stream started before `close()` keeps its key (review 069 B); a closed session stays closed (review 069 C).
 * SP-27: the server stores a share's record, never its secret (D-71).
 * Threats: TH-01, TH-29.
 */
import { vaultInternals } from "../../src/account/vault.js";
import { sessionInternals } from "../../src/team/session.js";
import { describe, expect, it } from "vitest";
import { decodeLinkKey, decodeShareSecret } from "../../src/encoding/link.js";
import { bundleOf, unguardedSuite } from "../support/forge.js";
import { outsider, servedKey } from "../support/link-client.js";
import { ContentStore } from "../support/content-store.js";
import { team, keysHandle } from "../support/teams.js";
import { replacePhrase } from "../support/fixtures.js";
import { openItemKey, parseItem } from "../../src/records/item.js";
import { openInboxKey, parseInbox } from "../../src/records/inbox.js";
import { parseMemberKeysWrap, unwrapMemberKeys } from "../../src/records/member-keys-wrap.js";
import { encryptItemPartStream } from "../../src/records/item.js";
import { world } from "../support/fixtures.js";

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
    const sender = (await outsider()).beginSubmission(linkKey, "team-1", "inbox-1", await servedKey(aliceTeam, "inbox-1"));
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
    const share = await session.shareItem("item-1", "share-1");
    content.putRecord("share-1", share.shareRecord);
    const secrets: Uint8Array[] = [
      decodeShareSecret(share.linkKey),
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

  it("lock() or a second unlock at any point of a vault call never wraps keys under the wiped account key (review 069 A)", async () => {
    const w = await world();
    const zeros = new Uint8Array(32);
    const opensUnderZeros = async (store: { list: (q: never) => Promise<unknown[]> }, accountId: string, version: number) => {
      let count = 0;
      for (const json of await store.list({ type: "member-keys-wrap", accountId, accountKeyVersion: version } as never)) {
        try {
          unwrapMemberKeys(parseMemberKeysWrap(json, { accountId, accountKeyVersion: version }), zeros);
          count++;
        } catch {
          // Doesn't open under zeros: as it should.
        }
      }
      return count;
    };
    for (let depth = 0; depth < 24; depth++) {
      const a = await w.account(`lock-${depth}`);
      const made = await (async () => {
        const created = a.vault.createTeam("team-1").then(() => true, () => false);
        await ticks(depth);
        a.vault.lock();
        return created;
      })();
      expect(await opensUnderZeros(a.store, `lock-${depth}`, 1)).toBe(0);
      // A rotation the user locked under: every team still re-wrapped, and the vault stays locked.
      await a.vault.unlockWithPin(a.pin);
      const rotated = a.vault.rotate({ phrase: a.recoveryPhrase, newPin: "9999" }).then(() => true, () => false);
      await ticks(depth);
      a.vault.lock();
      if (await rotated) {
        expect(a.vault.isUnlocked).toBe(false);
        if (made) expect(await a.store.list({ type: "member-keys-wrap", accountId: `lock-${depth}`, accountKeyVersion: 2 })).not.toHaveLength(0);
        expect(await opensUnderZeros(a.store, `lock-${depth}`, 2)).toBe(0);
      }
    }
    // A second unlock while a call runs replaces the vault's account the same way.
    for (let depth = 0; depth < 40; depth += 2) {
      const b = await w.account(`unlock-${depth}`);
      const unlocking = b.vault.unlockWithPin(b.pin).catch(() => undefined);
      await ticks(depth);
      await Promise.all([b.vault.createTeam("team-1").catch(() => undefined), unlocking]);
      expect(await opensUnderZeros(b.store, `unlock-${depth}`, 1)).toBe(0);
    }
  }, 300000);

  it("a part stream started before close() keeps its key: a stream the server built under zeros yields nothing (review 069 B)", async () => {
    const { aliceTeam } = await team("bob");
    const content = new ContentStore();
    const big = new Uint8Array(4 * 1024 * 1024 + 1).fill(7);
    const draft = aliceTeam.beginItem();
    content.put("x", 0, draft.addPart(big));
    await draft.seal("x");
    async function* chosen() {
      yield new Uint8Array(4 * 1024 * 1024 + 1).fill(0x41);
    }
    const forged: Uint8Array[] = [];
    for await (const chunk of encryptItemPartStream(unguardedSuite, new Uint8Array(32), 0, chosen(), () => undefined)) forged.push(chunk);
    for (const [ciphertext, expected] of [[forged, "DECRYPTION_FAILED"], [[content.get("x", 0)], "ok"]] as const) {
      const item = await aliceTeam.openItem("x");
      let release!: () => void;
      const fetched = new Promise<void>((resolve) => (release = resolve));
      const stream = item.partStream(0, async () => {
        await fetched;
        return (async function* () {
          for (const c of ciphertext) yield c;
        })();
      });
      const first = stream.next();
      await ticks(2);
      item.close();
      release();
      const yielded: Uint8Array[] = [];
      const outcome = await (async () => {
        const head = await first;
        if (!head.done) yielded.push(head.value);
        for await (const chunk of stream) yielded.push(chunk);
        return "ok";
      })().catch((error) => error.code);
      expect(outcome).toBe(expected);
      if (expected !== "ok") expect(yielded).toEqual([]);
      else expect(yielded.reduce((n, c) => n + c.length, 0)).toBe(big.length);
    }
  }, 120000);

  it("a closed session stays closed: no invite, write or rotation after close() (review 069 C)", async () => {
    const { aliceTeam } = await team("bob");
    const owner = aliceTeam.owner();
    aliceTeam.close();
    await expect(owner.createInvite()).rejects.toThrow(/closed/);
    expect(() => aliceTeam.owner()).toThrow(/closed/);
    expect(() => aliceTeam.beginItem()).toThrow(/closed/);
  });
});

/** A copy of a team key, from a session that stays open. */
async function keyOf(session: Awaited<ReturnType<typeof team>>["aliceTeam"], version: number): Promise<Uint8Array> {
  return sessionInternals(session).teamKey(version);
}
