/**
 * SP-06: A removed member can't open items encrypted after a rotation.
 * SP-07: the removing owner never writes below the version it wrote (review 057 C), nor reports a
 * rotation the server didn't store (review 059 A); no context writes below its device's anchor (review 059 B),
 * nor makes an invite or anchor below it (review 061 D). Removing oneself is refused (review 061 E).
 * Threats: TH-14.
 */
import { StoreConflictError } from "../../src/errors.js";
import { vaultInternals } from "../../src/account/vault.js";
import { sessionInternals } from "../../src/team/session.js";
import { describe, expect, it, vi } from "vitest";
import { openItemKey, parseItem } from "../../src/records/item.js";
import { ContentStore, addParts, read } from "../support/content-store.js";
import { bundleOf } from "../support/forge.js";
import { accessOf } from "../support/forge.js";
import { team, keysHandle } from "../support/teams.js";
import { decodeAnchor, decodeInvite } from "../../src/encoding/link.js";


describe("SP-06: a removed member can't open what comes after the rotation", () => {
  it("nothing bob held opens the new version or items created with it", async () => {
    const { members, aliceTeam } = await team("bob", "carol");
    const bob = members.bob!;
    const bobSession = await bob.vault.openTeam("team-1");
    const held = { v1: await sessionInternals(bobSession).teamKey(1), bundle: await bundleOf(bob.vault), accountKey: vaultInternals(bob.vault).account().key };

    const { version } = await aliceTeam.owner().rotate({ keep: ["carol"] });
    await addParts(aliceTeam.beginItem(), new ContentStore(), "after", ["new secret"]).seal("after");

    // Bob's session and every key he held.
    await expect(bobSession.openItem("after")).rejects.toEqual(expect.objectContaining({ code: "NOT_GRANTED" }));
    expect((await bob.vault.openTeam("team-1")).state).toBe("pending");
    const item = parseItem(await bob.store.get({ type: "item", teamId: "team-1", itemId: "after" }), { teamId: "team-1", itemId: "after" });
    for (const key of [held.v1, held.accountKey]) {
      expect(() => openItemKey(item, key)).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
    }
    expect(await accessOf(bob.store, "bob", version)).toBeNull();
    const carolAccess = (await accessOf(bob.store, "carol", version))!;
    expect(() => carolAccess.open(held.bundle.pairs.encryption)).toThrow();

    // Items from before stay readable: history is not protected (AS-07).
    expect((await members.carol!.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("forgetting someone in the keep list costs them access, never leaks it", async () => {
    const { members, aliceTeam } = await team("bob");
    await aliceTeam.owner().rotate({ keep: [] });
    expect((await members.bob!.vault.openTeam("team-1")).state).toBe("pending");
    expect((await aliceTeam.owner().overview(["alice"])).warnings.map((x) => x.code)).not.toContain("rotation-needed");
  });

  it("the overview flags holders that are no longer active", async () => {
    const { aliceTeam } = await team("bob");
    const codes = async (active: string[]) => (await aliceTeam.owner().overview(active)).warnings.map((x) => x.code);
    expect(await codes(["alice", "bob"])).not.toContain("rotation-needed");
    expect(await codes(["alice"])).toContain("rotation-needed");
  });

  it("Limit: re-admitting the member in a later rotation opens the gap", async () => {
    const { members, aliceTeam } = await team("bob");
    await aliceTeam.owner().rotate({ keep: [] });
    const content = new ContentStore();
    await addParts(aliceTeam.beginItem(), content, "while-away", ["gap"]).seal("while-away");
    await aliceTeam.owner().approve([await keysHandle(aliceTeam, "bob", 1)]);
    const bob = await members.bob!.vault.openTeam("team-1");
    expect(bob.state).toBe("ready");
    expect(read(await (await bob.openItem("while-away")).part(0, content.get("while-away", 0)))).toBe("gap");
  });

  it("the removing owner's session refuses a chain served below the version it wrote (review 057 C)", async () => {
    const { members, aliceTeam } = await team("bob");
    const before = aliceTeam.currentVersion;
    // The server stores the rotation, then serves the chain below it.
    members.alice!.store.onCommit(() => void members.alice!.store.rollback("team-1", before));
    await expect(aliceTeam.owner().remove(["bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "rollback" });
    expect(aliceTeam.state).toBe("unverified");
  });

  it("a rotation the server acknowledges without storing is refused when another record holds that version (review 059 A)", async () => {
    const { members, aliceTeam } = await team("bob", "carol");
    await aliceTeam.owner().setOwners(["alice", "carol"]);
    const carol = members.carol!;
    const carolTeam = await carol.vault.openTeam("team-1");
    // alice writes the next version; carol's session, on another device, hasn't seen it.
    await aliceTeam.owner().rotate({ keep: ["bob", "carol"] });
    // The server acknowledges carol's removal of bob without storing it.
    const real = carol.store.inner;
    carol.store.inner = {
      get: (key) => real.get(key),
      list: (query) => real.list(query),
      getAccountKeyVersion: (accountId) => real.getAccountKeyVersion(accountId),
      commit: async () => {},
    };
    await expect(carolTeam.owner().remove(["bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "chain_conflict" });
    expect(carolTeam.state).toBe("unverified");
  });

  it("a context behind its device's anchor catches up before it writes (review 059 B)", async () => {
    const { members, aliceTeam } = await team("bob", "carol");
    const carol = members.carol!;
    const stale = await carol.vault.openTeam("team-1");
    await aliceTeam.owner().remove(["bob"]);
    // Another context of carol's device verifies the removal: the device anchor moves to it.
    const fresh = await carol.vault.openTeam("team-1");
    expect(fresh.currentVersion).toBeGreaterThan(stale.currentVersion);
    const attempts: number[] = [];
    carol.store.onCommit((ops) => {
      for (const op of ops) if (op.op === "create" && op.key.type === "item") attempts.push((op.record as { teamKeyVersion: number }).teamKeyVersion);
    });
    const draft = stale.beginItem();
    draft.addPart(new TextEncoder().encode("new"));
    await draft.seal("after-removal");
    // Never tried below the anchor, so a server accepting stale writes gets none.
    expect(attempts).toEqual([fresh.currentVersion]);
  });

  it("an invite or anchor made in a stale context is rooted at its device's anchor (review 061 D)", async () => {
    const { members } = await team("bob", "carol");
    const alice = members.alice!;
    const stale = await alice.vault.openTeam("team-1");
    const fresh = await alice.vault.openTeam("team-1");
    const { rotatedTo } = await fresh.owner().remove(["carol"]);
    expect(stale.currentVersion).toBeLessThan(rotatedTo);
    expect(decodeInvite(await stale.owner().createInvite()).anchor.version).toBe(rotatedTo);
    const other = await alice.vault.openTeam("team-1");
    const behind = await alice.vault.openTeam("team-1");
    const { rotatedTo: next } = await other.owner().remove(["bob"]);
    expect(decodeAnchor(await behind.inviteAnchor()).version).toBe(next);
  });

  it("removing oneself is refused before anything is written (review 061 E)", async () => {
    const { members, aliceTeam } = await team("bob");
    const commits = members.alice!.store.commits.length;
    await expect(aliceTeam.owner().remove(["alice"])).rejects.toMatchObject({ code: "MALFORMED_RECORD" });
    await expect(aliceTeam.owner().remove(["bob", "alice"])).rejects.toMatchObject({ code: "MALFORMED_RECORD" });
    expect(members.alice!.store.commits.length).toBe(commits);
  });
});

describe("SP-06: a draft whose seal reached the store is bound to its id (review 076 A, 077 A)", () => {
  /** The store keeps the item, then answers `failure`, as a server or a lost reply would. */
  function keepThenFail(store: { inner: { commit: (ops: never) => Promise<void> } }, failure: () => Error) {
    const inner = store.inner;
    const commit = inner.commit.bind(inner);
    vi.spyOn(inner, "commit").mockImplementation(async (ops: never) => {
      if (!(ops as { key?: { type?: string } }[]).some((op) => op.key?.type === "item")) return commit(ops);
      vi.restoreAllMocks();
      await commit(ops);
      throw failure();
    });
  }

  it.each([
    ["a lost reply (STORE_ERROR)", () => new Error("connection reset"), "STORE_ERROR"],
    ["a server answering STALE_VERSION after storing", () => new StoreConflictError("taken"), "STALE_VERSION"],
  ] as const)("%s: no new part, no other id, so content added after a removal never shares the key", async (_name, failure, code) => {
    const { aliceTeam, members } = await team("bob");
    const draft = aliceTeam.beginItem();
    draft.addPart(new TextEncoder().encode("before"));
    keepThenFail(members.alice!.store as never, failure);
    await expect(draft.seal("item-1")).rejects.toEqual(expect.objectContaining({ code }));
    await aliceTeam.owner().remove(["bob"]);
    expect(() => draft.addPart(new TextEncoder().encode("after bob's removal"))).toThrow(/seal failed/);
    await expect(draft.seal("item-2")).rejects.toThrow(/seal failed/);
    // The same id again: the first seal was stored, so it is taken.
    await expect(draft.seal("item-1")).rejects.toEqual(expect.objectContaining({ code: "STALE_VERSION" }));
    draft.discard();
    expect(await members.alice!.store.get({ type: "item", teamId: "team-1", itemId: "item-2" })).toBeNull();
  });

  it("a seal refused before the store leaves the draft open", async () => {
    const { aliceTeam } = await team();
    const draft = aliceTeam.beginItem();
    draft.addPart(new TextEncoder().encode("x"));
    await expect(draft.seal("")).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    draft.addPart(new TextEncoder().encode("y"));
    await draft.seal("item-1");
  });
});

describe("SP-07: after a rotation that failed, the session writes nothing below the version it sent (review 076 B, 077 B)", () => {
  type Inner = { commit: (ops: never) => Promise<void>; list: (q: never) => Promise<unknown[]>; get: (k: never) => Promise<unknown> };

  /** Fails alice's next team rotation as `how` says; `hide` serves the chain without versions above `upTo`. */
  function rig(store: { inner: Inner }, how: "lost-reply" | "conflict-after-store" | "not-stored" | "reload-fails") {
    const inner = store.inner;
    const commit = inner.commit.bind(inner);
    const list = inner.list.bind(inner);
    const sent: { type: string; version: number }[] = [];
    let failReload = false;
    const state = { hideAbove: Infinity, used: false };
    vi.spyOn(inner, "commit").mockImplementation(async (ops: never) => {
      for (const op of ops as { key?: { type: string }; record?: { teamKeyVersion?: number; version?: number } }[]) {
        if (op.key?.type === "item") sent.push({ type: "item", version: op.record!.teamKeyVersion! });
      }
      const rotation = (ops as { key?: { type: string } }[]).some((op) => op.key?.type === "team-key-version");
      if (!rotation) return commit(ops);
      const isFirst = !state.used;
      if (!isFirst) return commit(ops);
      state.used = true;
      if (how === "not-stored") throw new Error("connection reset");
      await commit(ops);
      if (how === "lost-reply") throw new Error("connection reset");
      if (how === "conflict-after-store") throw new StoreConflictError("refused");
      failReload = true;
    });
    vi.spyOn(inner, "list").mockImplementation(async (q: never) => {
      if (failReload && (q as { type: string }).type === "team-key-version") {
        failReload = false;
        throw new Error("connection reset");
      }
      const result = await list(q);
      return (q as { type: string }).type === "team-key-version" ? result.filter((r) => (r as { version: number }).version <= state.hideAbove) : result;
    });
    return Object.assign(state, { sent });
  }

  it.each(["lost-reply", "conflict-after-store", "reload-fails"] as const)(
    "%s: the next seal is never below the version sent, and goes ahead once it is served",
    async (how) => {
      const { aliceTeam, members } = await team("bob", "carol");
      const before = aliceTeam.currentVersion;
      const content = new ContentStore();
      const first = aliceTeam.beginItem();
      content.put("item-0", 0, first.addPart(new TextEncoder().encode("history")));
      await first.seal("item-0");
      const r = rig(members.alice!.store as never, how);
      // The server keeps the new version from this session while it can.
      r.hideAbove = before;
      await expect(aliceTeam.owner().remove(["bob"])).rejects.toBeDefined();
      const draft = aliceTeam.beginItem();
      draft.addPart(new TextEncoder().encode("after bob's removal"));
      await expect(draft.seal("item-1")).rejects.toEqual(expect.objectContaining({ code: "STALE_VERSION" }));
      expect(r.sent.filter((s) => s.version <= before)).toEqual([]);
      // Reads keep working.
      const opened = await aliceTeam.openItem("item-0");
      expect(read(await opened.part(0, content.fetcher("item-0", 0)))).toBe("history");
      // Once the version is served, writes go ahead above it.
      r.hideAbove = Infinity;
      const next = aliceTeam.beginItem();
      next.addPart(new TextEncoder().encode("later"));
      await next.seal("item-2");
      expect(r.sent.every((s) => s.version > before)).toBe(true);
      vi.restoreAllMocks();
    },
  );

  it("a rotation the store never kept: writes wait, and retrying the rotation succeeds", async () => {
    const { aliceTeam, members } = await team("bob", "carol");
    const before = aliceTeam.currentVersion;
    const r = rig(members.alice!.store as never, "not-stored");
    await expect(aliceTeam.owner().remove(["bob"])).rejects.toEqual(expect.objectContaining({ code: "STORE_ERROR" }));
    const draft = aliceTeam.beginItem();
    draft.addPart(new TextEncoder().encode("x"));
    await expect(draft.seal("item-1")).rejects.toEqual(expect.objectContaining({ code: "STALE_VERSION" }));
    await aliceTeam.owner().remove(["bob"]);
    expect(aliceTeam.currentVersion).toBe(before + 1);
    await draft.seal("item-1");
    expect(r.sent.every((s) => s.version > before)).toBe(true);
    vi.restoreAllMocks();
  });
});
