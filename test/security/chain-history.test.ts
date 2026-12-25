/**
 * SP-07: a client never goes back to an older team state. The history below a session's roots is read
 * once per session and kept, pinned by hash, never a root (§5.8, §6.2, plan 043, review 079).
 * SP-12, SP-22: an owner's quiet check reads none of it (D-73).
 * Threats: TH-05, TH-38.
 */
import { describe, expect, it } from "vitest";
import { meter } from "../support/meter.js";
import { team } from "../support/teams.js";

const others = ["bob", "carol"];

async function longTeam(versions: number) {
  const t = await team(...others);
  for (let v = t.aliceTeam.currentVersion; v < versions; v++) await t.aliceTeam.owner().rotate({ keep: others });
  return t;
}

describe("SP-07: the history below the roots is read once per session (plan 043)", () => {
  it("after a rotation, the next overview fetches only the versions above what the session holds", async () => {
    const { members, aliceTeam } = await longTeam(12);
    const alice = members.alice!;
    // carol is out but still listed as active: an account waiting for access makes the overview read the history (D-73).
    await aliceTeam.owner().rotate({ keep: ["bob"] });
    (await alice.vault.openTeam("team-1")).close();
    const s = await alice.vault.openTeam("team-1");
    const m = meter(alice.store as never);
    await s.owner().overview(others);
    expect(m.chainVersions.flat()).toContain(1);
    m.reset();
    await s.owner().rotate({ keep: ["bob"] });
    await s.owner().overview(others);
    const fetched = m.chainVersions.flat();
    expect(fetched.filter((v) => v < 13)).toEqual([]);
  });

  it("a session opened while the floor lagged reloads from the floor its open wrote (review 079 D)", async () => {
    const { members } = await longTeam(12);
    const alice = members.alice!;
    // alice's floor still sits at version 1: the vault hasn't opened the team since it was created.
    const s = await alice.vault.openTeam("team-1");
    const m = meter(alice.store as never);
    await s.owner().rotate({ keep: others });
    expect(m.queries.filter((q) => q.type === "team-key-version").every((q) => (q.fromVersion ?? 1) >= 12)).toBe(true);
  });
});

describe("SP-22: an owner's quiet check reads no history (D-73, review 096 A)", () => {
  /** Alice's next session, her floor at the tip, with its requests counted. */
  async function ownerSession(alice: Awaited<ReturnType<typeof longTeam>>["members"][string]) {
    (await alice!.vault.openTeam("team-1")).close();
    const session = await alice!.vault.openTeam("team-1");
    return { session, m: meter(alice!.store as never) };
  }

  it("with nothing to decide, reconcile and overview list the member keys and nothing else", async () => {
    const { members } = await longTeam(12);
    const { session, m } = await ownerSession(members.alice!);
    const report = await session.owner().reconcile(["alice", ...others]);
    expect(report).toMatchObject({ removed: [], approvedRekeys: [], needsHuman: [] });
    await session.owner().overview(["alice", ...others]);
    expect(m.queries.map((q) => q.type)).toEqual(["member-keys", "member-keys"]);
    expect(m.calls).toBe(2);
  });

  it("nor for a former member whose keys stay published, as they always do", async () => {
    const { members, aliceTeam } = await longTeam(12);
    await aliceTeam.owner().remove(["carol"]);
    const { session, m } = await ownerSession(members.alice!);
    expect((await session.owner().reconcile(["alice", "bob"])).needsHuman).toEqual([]);
    expect(m.chainVersions).toEqual([]);
  });

  it("a removal reads no history either", async () => {
    const { members } = await longTeam(12);
    const { session, m } = await ownerSession(members.alice!);
    expect((await session.owner().reconcile(["alice", "bob"])).removed).toEqual(["carol"]);
    expect(m.chainVersions.flat().filter((v) => v < 12)).toEqual([]);
  });

  it("an active account without the current version is still told outdated, from the history", async () => {
    const { members, aliceTeam } = await longTeam(12);
    await aliceTeam.owner().remove(["carol"]);
    const { session, m } = await ownerSession(members.alice!);
    expect((await session.owner().reconcile(["alice", ...others])).needsHuman).toMatchObject([{ accountId: "carol", reason: "outdated" }]);
    expect(m.chainVersions.flat()).toContain(1);
  });
});

describe("SP-07: toVersion bounds what reaching back fetches; a store may return more, never fewer (review 079 A)", () => {
  async function oldItemSession() {
    const t = await longTeam(10);
    const { ContentStore } = await import("../support/content-store.js");
    const content = new ContentStore();
    // An item at version 10, opened later from version 14, so the session reaches back below its floor.
    const d = t.aliceTeam.beginItem();
    content.put("item-0", 0, d.addPart(new TextEncoder().encode("history")));
    await d.seal("item-0");
    for (let v = 10; v < 14; v++) await t.aliceTeam.owner().rotate({ keep: others });
    // bob opens with his floor at the tip, so the item lies below it.
    const bob = t.members.bob!;
    (await bob.vault.openTeam("team-1")).close();
    return { bob, content };
  }

  it("chainFrom asks for the missing versions only", async () => {
    const { bob, content } = await oldItemSession();
    const s = await bob.vault.openTeam("team-1");
    const m = meter(bob.store as never);
    const item = await s.openItem("item-0");
    expect(new TextDecoder().decode(await item.part(0, content.fetcher("item-0", 0)))).toBe("history");
    const reachBack = m.queries.filter((q) => q.type === "team-key-version" && q.toVersion !== undefined);
    expect(reachBack.length).toBeGreaterThan(0);
    expect(m.chainVersions.flat().every((v) => v < 14)).toBe(true);
  });

  it.each([
    ["the whole chain, ignoring toVersion", (all: unknown[]) => all],
    // Two records for one version would be the server's equivocation: chain_conflict, as before.
    ["no upper bound, as a store that predates it", (all: unknown[], asked: unknown[]) => all.filter((r) => (r as { version: number }).version >= (asked[0] as { version: number }).version)],
  ] as const)("a store returning more (%s) yields the same chain", async (_name, serve) => {
    const { bob, content } = await oldItemSession();
    const inner = (bob.store as unknown as { inner: { list: (q: never) => Promise<unknown[]> } }).inner;
    const list = inner.list.bind(inner);
    inner.list = async (query: never) => {
      const q = query as { type: string; teamId: string; toVersion?: number };
      const asked = await list(query);
      if (q.type !== "team-key-version" || q.toVersion === undefined) return asked;
      const all = await list({ type: "team-key-version", teamId: q.teamId, fromVersion: 1 } as never);
      return serve(all, asked);
    };
    const s = await bob.vault.openTeam("team-1");
    const item = await s.openItem("item-0");
    expect(new TextDecoder().decode(await item.part(0, content.fetcher("item-0", 0)))).toBe("history");
  });

  it("a store returning fewer is a rollback", async () => {
    const { bob } = await oldItemSession();
    const inner = (bob.store as unknown as { inner: { list: (q: never) => Promise<unknown[]> } }).inner;
    const list = inner.list.bind(inner);
    inner.list = async (query: never) => {
      const q = query as { type: string; toVersion?: number };
      const result = await list(query);
      return q.type === "team-key-version" && q.toVersion !== undefined ? result.slice(1) : result;
    };
    const s = await bob.vault.openTeam("team-1");
    await expect(s.openItem("item-0")).rejects.toEqual(expect.objectContaining({ code: "TRUST_FAILURE", reason: "rollback" }));
  });
});

describe("a rotation reads the team's keys in one listing (review 079 B)", () => {
  it("no per-account listing, whatever the team's size", async () => {
    const { aliceTeam, members } = await team("bob", "carol", "dave", "erin");
    const m = meter(members.alice!.store as never);
    await aliceTeam.owner().rotate({ keep: ["bob", "carol", "dave", "erin"] });
    const memberKeys = m.queries.filter((q) => q.type === "member-keys");
    expect(memberKeys.filter((q) => q.accountId !== undefined)).toEqual([]);
    expect(memberKeys.length).toBeLessThanOrEqual(2);
  });
});
