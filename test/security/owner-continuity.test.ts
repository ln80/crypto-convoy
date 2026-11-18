/**
 * SP-16: Losing one owner never freezes a team with other owners.
 * Threats: TH-18.
 */
import { describe, expect, it } from "vitest";
import { requestOf, team, keysHandle } from "../support/teams.js";

describe("SP-16: another owner keeps the team running", () => {
  it("bob removes an unreachable alice, admits a member, rotates, and re-adds her with new keys", async () => {
    const { members, aliceTeam, w } = await team("bob");
    await aliceTeam.owner().setOwners(["alice", "bob"], { keep: ["bob"] });
    const bob = await members.bob!.vault.openTeam("team-1");

    // alice loses her credentials: bob acts alone.
    await bob.owner().setOwners(["bob"], { keep: [] });
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1");
    await bob.owner().approve([await keysHandle(bob, "dave", 1)]);
    await bob.owner().rotate({ keep: ["dave"] });
    expect(bob.currentVersion).toBe(6);

    // alice comes back with a new account on the same id and new member keys.
    const back = await w.device("alice");
    await back.vault.recover(members.alice!.recoveryPhrase, "2468");
    await back.vault.rekey("team-1");
    const request = await requestOf(bob.owner(), "alice");
    expect(request).toMatchObject({ status: "outdated", proof: "none" });
    await bob.owner().approve([request.keys!]);
    await bob.owner().setOwners(["alice", "bob"], { keep: ["alice", "dave"] });
    const alice = await back.vault.openTeam("team-1");
    expect(alice.state).toBe("ready");
    expect(alice.owners()).toEqual(["alice", "bob"]);
  });
});

describe("SP-16: a listed owner steps down before leaving (D-65, review 032 C)", () => {
  it("two owners can't both leave: each steps down first, and the last can't", async () => {
    const { members, aliceTeam } = await team("bob");
    await aliceTeam.owner().setOwners(["alice", "bob"], { keep: ["bob"] });
    await expect(members.bob!.vault.leaveTeam("team-1")).rejects.toEqual(expect.objectContaining({ code: "LAST_OWNER" }));
    // bob steps down himself, then leaves.
    await (await members.bob!.vault.openTeam("team-1")).owner().setOwners(["alice"]);
    await members.bob!.vault.leaveTeam("team-1");
    expect((await members.bob!.vault.openTeam("team-1")).state).toBe("not-joined");
    // alice, now the only owner, can't.
    await expect(members.alice!.vault.leaveTeam("team-1")).rejects.toEqual(expect.objectContaining({ code: "LAST_OWNER" }));
  });

  it("a rotation may name as owner an account whose keys it approves (§6.7, review 035 D)", async () => {
    const { w, aliceTeam } = await team();
    const carol = await w.account("carol");
    await carol.vault.joinTeam("team-1");
    await aliceTeam.owner().setOwners(["alice", "carol"], { approve: [await keysHandle(aliceTeam, "carol", 1)] });
    const session = await carol.vault.openTeam("team-1");
    expect(session.state).toBe("ready");
    expect(session.owners()).toEqual(["alice", "carol"]);
  });

  it("a member who isn't an owner leaves", async () => {
    const { members } = await team("bob");
    await members.bob!.vault.leaveTeam("team-1");
    expect((await members.bob!.vault.openTeam("team-1")).state).toBe("not-joined");
  });

  it("an owner left out of a rotation is a caller's mistake: MALFORMED_RECORD, before anything is written", async () => {
    const { aliceTeam } = await team("bob");
    await aliceTeam.owner().setOwners(["alice", "bob"], { keep: ["bob"] });
    const owner = aliceTeam.owner();
    await expect(owner.remove(["bob"])).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    await expect(owner.setOwners(["alice", "bob"], { keep: [] })).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    await expect(owner.rotate({ keep: [] })).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    expect(aliceTeam.currentVersion).toBe(3);
    expect(aliceTeam.state).toBe("ready");
  });

  it("wraps hidden from the owner check only never make a listed owner leave (review 065 C)", async () => {
    const { members, aliceTeam, w } = await team("bob");
    await aliceTeam.owner().setOwners(["bob"], { keep: ["bob"] });
    const bob = members.bob!;
    await bob.vault.openTeam("team-1");
    const device = await w.device("bob");
    await device.vault.recover(bob.recoveryPhrase, "1111");
    // The first wrap listing is empty, and the chain stops before bob owned the team.
    const store = device.store;
    const list = store.list.bind(store);
    let first = true;
    store.list = async (query) => {
      if (first && query.type === "member-keys-wrap") {
        first = false;
        return [];
      }
      return list(query);
    };
    store.rollback("team-1", 2);
    await device.vault.leaveTeam("team-1").catch(() => undefined);
    store.list = list;
    store.reset();
    expect((await bob.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("leaveTeam with every wrap hidden is refused, and keeps the device's anchors (review 069 C)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    await bob.vault.openTeam("team-1");
    const anchor = await bob.localKeys.getAnchor("bob", "team-1");
    bob.store.hideInList({ type: "member-keys-wrap" }, { teamId: "team-1" });
    await expect(bob.vault.leaveTeam("team-1")).rejects.toEqual(expect.objectContaining({ code: "NOT_GRANTED" }));
    expect(await bob.localKeys.getAnchor("bob", "team-1")).toEqual(anchor);
    bob.store.reset();
    expect((await bob.vault.openTeam("team-1")).state).toBe("ready");
  });
});
