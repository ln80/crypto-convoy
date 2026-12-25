/**
 * SP-28: A quantum computer can't open what a switched team stored (deferred until the suite is
 * frozen). SP-22: reconcile's switch changes nobody's access.
 * Threats: TH-32. Protocol §15.2, §15.3, §15.6.
 */
import { describe, expect, it } from "vitest";
import { createMemberKem, memberKemToJson } from "../../src/records/member-kem.js";
import { createTeamKeyVersion, parseTeamKeyVersion, teamKeyVersionToJson, versionFits } from "../../src/records/team-key-version.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import type { TeamSession } from "../../src/team/session.js";
import { bundleOf, strangerKeys, versionRecord } from "../support/forge.js";
import { FAST, POST_QUANTUM, world } from "../support/fixtures.js";
import { keysHandle, teamIn } from "../support/teams.js";

const PQ = cc1Xwing.id;
type World = ReturnType<typeof world>;
const withSetting = () => world({ settings: POST_QUANTUM });
const kemKey = (accountId: string, memberKeysVersion = 1) => ({ type: "member-kem", teamId: "team-1", accountId, memberKeysVersion }) as const;
const stored = (w: World, accountId: string, version = 1) => w.server.as(accountId).get(kemKey(accountId, version));
const suiteOf = async (w: World, version: number) => (await versionRecord(w.server.as("alice"), "team-1", version)).suite.id;

/** The account's client, updated and with the setting on, on a new device. */
async function upgraded(w: World, accountId: string) {
  const device = await w.device(accountId, { settings: POST_QUANTUM });
  await device.vault.unlockWithPin("1234");
  return device;
}
/** An item written in the session and read back by another. */
async function shares(from: TeamSession, to: TeamSession, itemId: string) {
  const draft = from.beginItem();
  const part = draft.addPart(new Uint8Array([7]));
  await draft.seal(itemId);
  return [...(await (await to.openItem(itemId)).part(0, part))];
}

describe("the setting off (§15.6)", () => {
  it("publishes, asks for and writes nothing of the suite", async () => {
    const w = world();
    const { members, aliceTeam } = await teamIn(w, "bob");
    const { store, vault } = members.alice!;
    store.failOn({ type: "member-kem" });
    expect(await aliceTeam.owner().overview(["alice", "bob"])).not.toHaveProperty("withoutPostQuantumKey");
    expect((await aliceTeam.owner().overview(["alice", "bob"])).suite).toBe("cc1");
    expect(await aliceTeam.owner().reconcile(["alice"])).toMatchObject({ rotatedTo: 3 });
    await vault.warnings();
    expect(await suiteOf(w, 3)).toBe("cc1");
    for (const { store: s } of Object.values(members)) expect(JSON.stringify(s.commits)).not.toMatch(/xwing|member-kem/);
  });
});

describe("SP-28: a new team starts in the post-quantum suite", () => {
  it("creates, admits, re-keys and removes, every version in the suite", async () => {
    const w = withSetting();
    const { members, aliceTeam } = await teamIn(w, "bob", "carol");
    const bobTeam = await members.bob!.vault.openTeam("team-1");
    expect(await shares(aliceTeam, bobTeam, "item-1")).toEqual([7]);
    await members.bob!.vault.rekey("team-1", { phrase: members.bob!.recoveryPhrase });
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 3, removed: ["carol"], needsHuman: [] });
    expect(await shares(aliceTeam, await members.bob!.vault.openTeam("team-1"), "item-2")).toEqual([7]);
    for (const n of [1, 2, 3]) expect(await suiteOf(w, n)).toBe(PQ);
    expect(await members.bob!.vault.warnings()).toEqual([]);
  });

  it("no X25519 key opens a roster entry", async () => {
    const w = withSetting();
    const { members } = await teamIn(w, "bob");
    const record = await versionRecord(w.server.as("alice"), "team-1", 2);
    const { pairs } = await bundleOf(members.bob!.vault);
    for (const { sealedTeamKey } of record.roster) {
      expect(() => cc1.sealOpen(pairs.encryption, sealedTeamKey)).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
    }
  });
});

describe("SP-22: a team switches as a whole, once every holder has a key", () => {
  it("waits for the last member, then switches without changing anyone's access", async () => {
    const w = world();
    const { members, aliceTeam } = await teamIn(w, "bob");
    expect(await shares(aliceTeam, await members.bob!.vault.openTeam("team-1"), "old")).toEqual([7]);
    const alice = await upgraded(w, "alice");
    const team = await alice.vault.openTeam("team-1");
    expect(await stored(w, "alice")).not.toBeNull();
    expect((await team.owner().overview(["alice", "bob"])).withoutPostQuantumKey).toEqual(["bob"]);
    expect(await team.owner().reconcile(["alice", "bob"])).not.toHaveProperty("rotatedTo");

    const bob = await upgraded(w, "bob");
    await bob.vault.openTeam("team-1");
    expect((await team.owner().overview(["alice", "bob"])).withoutPostQuantumKey).toEqual([]);
    const switched = { rotatedTo: 3, removed: [], approvedRekeys: [], needsHuman: [] };
    expect(await team.owner().reconcile(["alice", "bob"], { dryRun: true })).toEqual({ dryRun: true, ...switched });
    expect(await team.owner().reconcile(["alice", "bob"])).toEqual({ dryRun: false, ...switched });
    const record = await versionRecord(w.server.as("alice"), "team-1", 3);
    expect([record.suite.id, record.roster.map((e) => e.accountId).sort(), record.owners.map((o) => o.accountId)]).toEqual([PQ, ["alice", "bob"], ["alice"]]);
    const bobTeam = await bob.vault.openTeam("team-1");
    expect(await shares(team, bobTeam, "new")).toEqual([7]);
    expect((await bobTeam.openItem("old")).parts).toHaveLength(1);
    expect(await team.owner().reconcile(["alice", "bob"])).not.toHaveProperty("rotatedTo");
  });

  it("never goes back: an owner with the setting off stays in the suite", async () => {
    const w = withSetting();
    await teamIn(w, "bob");
    const off = await w.device("alice", { settings: FAST });
    await off.vault.unlockWithPin("1234");
    const team = await off.vault.openTeam("team-1");
    expect((await team.owner().overview(["alice", "bob"])).suite).toBe(PQ);
    expect(await team.owner().reconcile(["alice", "bob"])).not.toHaveProperty("rotatedTo");
    await team.owner().remove(["bob"]);
    expect(await suiteOf(w, 3)).toBe(PQ);
  });

  it("a member with the setting off publishes with the keys it makes for a switched team", async () => {
    const w = withSetting();
    const { members, aliceTeam } = await teamIn(w, "bob");
    const off = await w.device("bob", { settings: FAST });
    await off.vault.unlockWithPin("1234");
    await off.vault.rekey("team-1", { phrase: members.bob!.recoveryPhrase });
    expect(await stored(w, "bob", 2)).not.toBeNull();
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 3, needsHuman: [] });
  });

  it("a store that refuses the key changes nothing else: the team opens", async () => {
    const w = world();
    await teamIn(w);
    const alice = await upgraded(w, "alice");
    alice.store.onCommit(() => { throw new Error("refused"); });
    expect((await alice.vault.openTeam("team-1")).state).toBe("ready");
    expect(await stored(w, "alice")).toBeNull();
    alice.store.reset().failOn({ type: "member-kem" });
    expect((await alice.vault.openTeam("team-1")).state).toBe("ready");
  });
});

describe("SP-28: a hostile server or session around the published keys", () => {
  /** A `member-kem` for bob whose private half the attacker has. */
  const junk = (w: World, signer: Uint8Array) =>
    w.server.as("bob").get({ type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 1 }).then((json) => {
      const keys = { ...(json as { teamId: string; accountId: string; memberKeysVersion: number }) };
      return memberKemToJson(createMemberKem(cc1Xwing, keys as never, signer));
    });

  it("a key bob didn't sign is missing: no switch, and bob is told", async () => {
    const w = world();
    const { members } = await teamIn(w, "bob");
    await members.bob!.store.commit([{ op: "create", key: kemKey("bob"), record: await junk(w, strangerKeys().signing.secretKey) }]);
    const team = await (await upgraded(w, "alice")).vault.openTeam("team-1");
    const bob = await upgraded(w, "bob");
    await bob.vault.openTeam("team-1");
    expect(await team.owner().reconcile(["alice", "bob"])).not.toHaveProperty("rotatedTo");
    expect((await team.owner().overview(["alice", "bob"])).withoutPostQuantumKey).toEqual(["bob"]);
    expect(await bob.vault.warnings()).toEqual([expect.objectContaining({ code: "foreign-member-keys", teamIds: ["team-1"] })]);
    // New keys clear it, and the approval switches the team in the same rotation.
    await bob.vault.rekey("team-1", { phrase: members.bob!.recoveryPhrase });
    expect(await bob.vault.warnings()).toEqual([]);
    expect(await team.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 3, needsHuman: [] });
    expect(await suiteOf(w, 3)).toBe(PQ);
  });

  it("a hidden key in a switched team stops the rotation and blocks the team", async () => {
    const w = withSetting();
    const { members, aliceTeam } = await teamIn(w, "bob", "carol");
    members.alice!.store.drop({ type: "member-kem", accountId: "bob" });
    await expect(aliceTeam.owner().remove(["carol"])).rejects.toEqual(expect.objectContaining({ code: "TRUST_FAILURE", reason: "key_mismatch" }));
    expect(aliceTeam.state).toBe("unverified");
    expect(await versionRecordOrNull(w, 3)).toBeNull();
  });

  it("new keys with no post-quantum key: never approved, reported, and a removal still goes ahead", async () => {
    const w = withSetting();
    const { members, aliceTeam } = await teamIn(w, "bob", "carol");
    await members.bob!.vault.rekey("team-1", { phrase: members.bob!.recoveryPhrase });
    members.alice!.store.drop({ type: "member-kem", accountId: "bob", memberKeysVersion: 2 });
    const handle = await keysHandle(aliceTeam, "bob", 2);
    const refused = expect.objectContaining({ code: "MALFORMED_RECORD" });
    const owner = aliceTeam.owner();
    await expect(owner.approve([handle])).rejects.toEqual(refused);
    await expect(owner.rotate({ keep: ["alice"], approve: [handle] })).rejects.toEqual(refused);
    await expect(owner.setOwners(["alice", "bob"], { approve: [handle] })).rejects.toEqual(refused);
    expect(await versionRecordOrNull(w, 3)).toBeNull();
    expect(await owner.reconcile(["alice", "bob"])).toMatchObject({
      rotatedTo: 3, removed: ["carol"], approvedRekeys: [], needsHuman: [{ accountId: "bob", reason: "no-post-quantum-key" }],
    });
    const record = await versionRecord(w.server.as("alice"), "team-1", 3);
    expect(record.roster.find((e) => e.accountId === "bob")!.memberKeysVersion).toBe(1);
  });

  it("a key hidden between the plan and the rotation cancels the switch, writing nothing", async () => {
    const w = world();
    await teamIn(w, "bob");
    await (await upgraded(w, "bob")).vault.openTeam("team-1");
    const alice = await upgraded(w, "alice");
    const team = await alice.vault.openTeam("team-1");
    const list = alice.store.list.bind(alice.store);
    let lists = 0;
    alice.store.list = async (query) => (query.type === "member-kem" && ++lists > 1 ? [] : list(query));
    expect(await team.owner().reconcile(["alice", "bob"])).not.toHaveProperty("rotatedTo");
    expect(lists).toBe(2);
    expect(await versionRecordOrNull(w, 3)).toBeNull();
  });

  it("a new key hidden between the plan and the rotation drops that approval, never the removal", async () => {
    const w = withSetting();
    const { members, aliceTeam } = await teamIn(w, "bob", "carol");
    await members.bob!.vault.rekey("team-1", { phrase: members.bob!.recoveryPhrase });
    const { store } = members.alice!;
    const list = store.list.bind(store);
    let lists = 0;
    store.list = async (query) => {
      if (query.type === "member-kem" && ++lists > 1) store.drop({ type: "member-kem", accountId: "bob", memberKeysVersion: 2 });
      return list(query);
    };
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 3, removed: ["carol"], approvedRekeys: [] });
    const record = await versionRecord(w.server.as("alice"), "team-1", 3);
    expect(record.roster.find((e) => e.accountId === "bob")!.memberKeysVersion).toBe(1);
  });
});

async function versionRecordOrNull(w: World, version: number) {
  return w.server.as("alice").get({ type: "team-key-version", teamId: "team-1", version });
}

describe("§15.3: a team too large for the record stays in cc1", () => {
  const signing = cc1.signingKeyPair(cc1.randomBytes(32));
  const kem = cc1Xwing.generateEncryptionKeyPair();
  const uuid = (i: number) => `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
  const input = (members: number) => {
    const signer = { accountId: uuid(0), signingPublicKey: signing.publicKey };
    const roster = Array.from({ length: members }, (_, i) => ({ accountId: uuid(i), memberKeysVersion: 1, keysHash: cc1.randomBytes(32), encryptionPublicKey: kem.publicKey }));
    return { teamId: uuid(9), version: 2, owners: [signer], createdAt: 1_700_000_000, signer, roster };
  };
  const sealed = (members: number) =>
    createTeamKeyVersion(cc1Xwing, { ...input(members), prevHash: cc1.randomBytes(32), signerSecretKey: signing.secretKey, teamKey: cc1.randomBytes(32), previousKey: cc1.randomBytes(32) });

  it("200 members fit, and the estimate stops exactly where the record does", () => {
    expect(versionFits(cc1Xwing, input(200))).toBe(true);
    let most = 200;
    while (versionFits(cc1Xwing, input(most + 1))) most++;
    const json = teamKeyVersionToJson(sealed(most));
    expect(JSON.stringify(json).length).toBeLessThanOrEqual(393_216);
    expect(parseTeamKeyVersion(json, { teamId: uuid(9) }).roster).toHaveLength(most);
    expect(() => sealed(most + 1)).toThrow(expect.objectContaining({ code: "MALFORMED_RECORD" }));
  });
});
