/**
 * SP-12: Compromised member keys can be replaced.
 * SP-23: a re-key with the recovery phrase is proven.
 * SP-12: retired keys are never approved again, from any roster loaded (reviews 057 A, 061 B).
 * Threats: TH-13, TH-37, TH-47.
 */
import { describe, expect, it } from "vitest";
import type { Vault } from "../../src/account/vault.js";
import { isConvoyError } from "../../src/errors.js";
import { hasValidRecoveryProof } from "../../src/records/member-keys.js";
import { accessOf, bundleOf, forgeMemberKeys, strangerKeys } from "../support/forge.js";
import { replacePhrase, world, type Device } from "../support/fixtures.js";
import { requestOf, team, keysHandle } from "../support/teams.js";

describe("SP-12: compromised member keys can be replaced", () => {
  it("a re-key without the phrase is unproven, and receives nothing until an owner rotates", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    await bob.vault.rekey("team-1");
    const rekeyed = await bob.vault.openTeam("team-1");
    expect(rekeyed.state).toBe("ready"); // still reading with the old keys
    expect(await requestOf(aliceTeam.owner(), "bob")).toMatchObject({
      status: "rekey-awaiting-approval",
      keys: { accountId: "bob", memberKeysVersion: 2 },
      proof: "none",
    });
    expect((await accessOf(bob.store, "bob", aliceTeam.currentVersion))!.memberKeysVersion).toBe(1);
  });

  it("keys only their own holder vouches for are never approved by a rotation that doesn't name them", async () => {
    const { members, aliceTeam } = await team("bob");
    const attacker = strangerKeys();
    await members.bob!.store.commit([
      { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 }, record: forgeMemberKeys("bob", 2, attacker) },
    ]);
    expect((await requestOf(aliceTeam.owner(), "bob")).proof).toBe("none");
    const { version } = await aliceTeam.owner().rotate({ keep: ["bob"] });
    expect((await accessOf(members.alice!.store, "bob", version))!.memberKeysVersion).toBe(1);
  });

  it("an approving rotation seals the new version to the new keys only", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    const old = await bundleOf(bob.vault);
    await bob.vault.rekey("team-1");
    const { version } = await aliceTeam.owner().rotate({ keep: ["bob"], approve: [await keysHandle(aliceTeam, "bob", 2)] });

    const access = (await accessOf(bob.store, "bob", version))!;
    expect(access.memberKeysVersion).toBe(2);
    const session = await bob.vault.openTeam("team-1");
    expect(session.state).toBe("ready");
    expect(session.currentVersion).toBe(version);

    // The old keys hold nothing for the new version: the roster seals it to the new keys only.
    expect(() => access.open(old.pairs.encryption)).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("the vault deletes the replaced keys once the new ones are approved, and the team still opens (§6.8 step 4)", async () => {
    const { w, members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    const wraps = async () =>
      (await bob.store.list({ type: "member-keys-wrap", accountId: "bob", accountKeyVersion: 1 })).map((j) => (j as { memberKeysVersion: number }).memberKeysVersion);
    await bob.vault.rekey("team-1");
    (await bob.vault.openTeam("team-1")).close();
    expect(await wraps()).toEqual([1, 2]); // not approved yet: the old keys still read

    await aliceTeam.owner().rotate({ keep: ["bob"], approve: [await keysHandle(aliceTeam, "bob", 2)] });
    const session = await bob.vault.openTeam("team-1");
    expect(session.state).toBe("ready");
    expect(await wraps()).toEqual([2]);
    // Every later open still verifies from the remaining keys' floor.
    expect((await bob.vault.openTeam("team-1")).state).toBe("ready");
    const phone = await w.device("bob");
    await phone.vault.unlockWithPin("1234");
    expect((await phone.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("keys replaced without proof from the current ones are flagged as unproven", async () => {
    const { members, aliceTeam } = await team("bob");
    await members.bob!.store.commit([
      { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 }, record: forgeMemberKeys("bob", 2, strangerKeys()) },
    ]);
    expect((await requestOf(aliceTeam.owner(), "bob")).proof).toBe("none");
  });

  it("an owner's re-key also replaces their signing key in the owner list", async () => {
    const { members, aliceTeam } = await team("bob");
    await aliceTeam.owner().setOwners(["alice", "bob"], { keep: ["bob"] });
    const bob = members.bob!;
    await bob.vault.rekey("team-1");
    await aliceTeam.owner().rotate({ keep: ["bob"], approve: [await keysHandle(aliceTeam, "bob", 2)] });
    const session = await bob.vault.openTeam("team-1");
    expect(session.ownerChanges.at(-1)).toEqual({ version: 4, signer: "alice", added: [], removed: [], rekeyed: ["bob"] });
    await session.owner().rotate({ keep: ["alice"] });
    expect(session.currentVersion).toBe(5);
  });

  it("an approval holds only for the keys the owner reviewed", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    await bob.vault.rekey("team-1");
    const reviewed = (await requestOf(aliceTeam.owner(), "bob")).keys!;
    expect(reviewed).toMatchObject({ accountId: "bob", memberKeysVersion: 2 });
    // A session thief publishes newer keys after the owner's review.
    await bob.store.commit([
      { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 3 }, record: forgeMemberKeys("bob", 3, strangerKeys()) },
    ]);
    await expect(aliceTeam.owner().rotate({ keep: ["bob"], approve: [reviewed] })).rejects.toSatisfy((e) => isConvoyError(e, "STALE_VERSION"));
    expect(aliceTeam.currentVersion).toBe(2);
  });

  it("an owner's own approval is pinned too, so newer keys can't take over their owner key", async () => {
    const { members, aliceTeam } = await team("bob");
    const alice = members.alice!;
    await alice.vault.rekey("team-1");
    await alice.store.commit([
      { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "alice", memberKeysVersion: 3 }, record: forgeMemberKeys("alice", 3, strangerKeys()) },
    ]);
    await expect(aliceTeam.owner().rotate({ keep: ["bob"], approve: [await keysHandle(aliceTeam, "alice", 2)] })).rejects.toSatisfy((e) =>
      isConvoyError(e, "STALE_VERSION"),
    );
    expect(aliceTeam.currentVersion).toBe(2);
  });

  it("a re-key with the recovery phrase carries the proof; another phrase is refused (SP-23)", async () => {
    const { members, w } = await team("bob");
    const bob = members.bob!;
    const held = await bundleOf(bob.vault);
    const { recoveryPhrase: other } = await w.account("mallory");
    await expect(bob.vault.rekey("team-1", { phrase: other })).rejects.toSatisfy((e) => isConvoyError(e, "WRONG_CREDENTIAL"));
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    const rekeyed = await bundleOf(bob.vault);
    expect(hasValidRecoveryProof(rekeyed.published, held.published.recoveryPublicKey)).toBe(true);
  });
});

describe("SP-12: keys published under the account by someone else never block the member (D-43)", () => {
  it("a re-key goes past a version a session thief took, and is approved; the vault reports the foreign keys until then", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    // Someone holding bob's session publishes keys at his next version.
    await bob.store.commit([{ op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 }, record: forgeMemberKeys("bob", 2, strangerKeys()) }]);
    expect(await bob.vault.warnings()).toContainEqual({ code: "foreign-member-keys", teamIds: ["team-1"], action: "secureAccount" });
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    expect((await bundleOf(bob.vault)).memberKeysVersion).toBe(3);
    expect(await bob.vault.warnings()).toEqual([]);
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ approvedRekeys: ["bob"] });
    expect((await bob.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("a first join goes past a version 1 someone else took", async () => {
    const { w, aliceTeam } = await team();
    const carol = await w.account("carol");
    await carol.store.commit([{ op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "carol", memberKeysVersion: 1 }, record: forgeMemberKeys("carol", 1, strangerKeys()) }]);
    await carol.vault.joinTeam("team-1");
    expect((await bundleOf(carol.vault)).memberKeysVersion).toBe(2);
    expect(await carol.vault.warnings()).toEqual([]);
    await aliceTeam.owner().approve([await keysHandle(aliceTeam, "carol", 2)]);
    expect((await carol.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("Limit (TH-47): bait published after each proven re-key keeps it from being approved while the thief keeps the session", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    for (const [real, bait] of [[2, 3], [4, 5]] as const) {
      await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
      await bob.store.commit([
        { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: bait }, record: forgeMemberKeys("bob", bait, strangerKeys()) },
      ]);
      expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ approvedRekeys: [], needsHuman: [{ accountId: "bob", reason: "rekey-unproven" }] });
      await expect(aliceTeam.owner().approve([await keysHandle(aliceTeam, "bob", real)])).rejects.toSatisfy((e) => isConvoyError(e, "STALE_VERSION"));
    }
    expect(await bob.vault.warnings()).toContainEqual({ code: "foreign-member-keys", teamIds: ["team-1"], action: "secureAccount" });
  });

  it("a record listed far above the account's consecutive versions raises no foreign-keys warning a re-key can't clear (review 055 E)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    const own = (await bob.store.get({ type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 1 })) as object;
    bob.store.addToList({ type: "member-keys", teamId: "team-1" }, { ...own, memberKeysVersion: 99 });
    expect((await bob.vault.warnings()).map((w) => w.code)).not.toContain("foreign-member-keys");
  });

  it("hiding an approved re-key's record never makes the retired keys read as a re-key (review 057 A)", async () => {
    const { members, aliceTeam } = await team("bob");
    const bob = members.bob!;
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    expect((await aliceTeam.owner().reconcile(["alice", "bob"])).approvedRekeys).toEqual(["bob"]);
    const retired = await keysHandle(aliceTeam, "bob", 1);
    const again = await members.alice!.vault.openTeam("team-1");

    // The server leaves bob's v2 out of alice's lists, still serving it to `get`: v1 would read as his newest keys.
    members.alice!.store.hideInList({ type: "member-keys" }, { accountId: "bob", memberKeysVersion: 2 });
    // Approving the retired keys by their handle is refused before anything is written…
    const commits = members.alice!.store.commits.length;
    await expect(aliceTeam.owner().approve([retired])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    expect(members.alice!.store.commits.length).toBe(commits);
    // …and so is any overview built from that list.
    await expect(again.owner().overview(["alice", "bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
  });

  it("an owner's own reconcile never re-approves its retired keys when the server hides the newer ones (review 057 A)", async () => {
    const { members } = await team("bob");
    const alice = members.alice!;
    await alice.vault.rekey("team-1", { phrase: alice.recoveryPhrase });
    // A session opened before the clean-up still holds both bundles.
    const session = await alice.vault.openTeam("team-1");
    expect((await session.owner().reconcile(["alice", "bob"])).approvedRekeys).toEqual(["alice"]);
    const approved = session.currentVersion;

    alice.store.hideInList({ type: "member-keys" }, { accountId: "alice", memberKeysVersion: 2 });
    await expect(session.owner().reconcile(["alice", "bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    alice.store.reset();
    expect((await members.bob!.vault.openTeam("team-1")).currentVersion).toBe(approved);
  });

  it("an outdated account is never re-admitted with keys it retired when the server hides the newer ones (review 061 B)", async () => {
    const { members, aliceTeam } = await team("bob");
    const alice = members.alice!;
    const bob = members.bob!;
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    expect((await aliceTeam.owner().reconcile(["alice", "bob"])).approvedRekeys).toEqual(["bob"]);
    const retired = await keysHandle(aliceTeam, "bob", 1);
    await aliceTeam.owner().remove(["bob"]);

    const session = await alice.vault.openTeam("team-1");
    const again = await alice.vault.openTeam("team-1");
    // bob is outdated now; the server leaves his v2 out of alice's lists, so v1 would read as his newest.
    alice.store.hideInList({ type: "member-keys" }, { accountId: "bob", memberKeysVersion: 2 });
    await expect(session.owner().overview(["alice", "bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    const commits = alice.store.commits.length;
    await expect(again.owner().approve([retired])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    expect(alice.store.commits.length).toBe(commits);
  });

  it("Limit: hidden newer keys of a former member go unnoticed until someone lets them back in (D-73)", async () => {
    const { members, aliceTeam } = await team("bob");
    const alice = members.alice!;
    const bob = members.bob!;
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    await aliceTeam.owner().reconcile(["alice", "bob"]);
    const retired = await keysHandle(aliceTeam, "bob", 1);
    await aliceTeam.owner().remove(["bob"]);
    const [quiet, listed, approving] = [await alice.vault.openTeam("team-1"), await alice.vault.openTeam("team-1"), await alice.vault.openTeam("team-1")];
    alice.store.hideInList({ type: "member-keys" }, { accountId: "bob", memberKeysVersion: 2 });

    // bob isn't active: nothing is decided about that account, so nothing is read, reported or written.
    const commits = alice.store.commits.length;
    expect(await quiet.owner().reconcile(["alice"])).toMatchObject({ removed: [], approvedRekeys: [], needsHuman: [] });
    // Active again, the retired keys are refused, by reconcile and by an approval in a session that ran no overview.
    await expect(listed.owner().reconcile(["alice", "bob"])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    await expect(approving.owner().approve([retired])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    // The session whose quiet check passed refuses them too.
    await expect(quiet.owner().approve([retired])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    expect(alice.store.commits.length).toBe(commits);
  });
});

describe("SP-12: warnings() reports foreign keys from one shared read (D-43, D-58, plan 046)", () => {
  const TEAMS = ["team-1", "team-2", "team-3"];
  const own = (teamId: string, memberKeysVersion = 1) => ({ type: "member-keys" as const, teamId, accountId: "alice", memberKeysVersion });
  const published = (teamId: string) => ({ type: "member-keys", teamId });

  /** Alice in three teams on two devices; `before(i, run)` runs once, before request `i` of the first device. */
  async function twoDevices() {
    const w = world({ budget: 1000 });
    const alice = await w.account("alice");
    for (const teamId of TEAMS) await alice.vault.createTeam(teamId);
    const other = await w.device("alice");
    await other.vault.unlockWithPin("1234");
    const hooks = new Map<number, () => Promise<unknown>>();
    let request = 0;
    const intercept = async () => {
      const run = hooks.get(request);
      hooks.delete(request++);
      await run?.();
    };
    const { store } = alice;
    const [get, list] = [store.get.bind(store), store.list.bind(store)];
    store.get = async (key) => (await intercept(), get(key));
    store.list = async (query) => (await intercept(), list(query));
    const before = (i: number, run: () => Promise<unknown>) => hooks.set(i, run);
    const start = () => (hooks.clear(), (request = 0));
    return { alice, other, before, start };
  }
  const codes = async (vault: Vault) => (await vault.warnings()).map((w) => w.code);
  /** Requests of a quiet call for three teams. */
  const REQUESTS = 6;

  it("an honest re-key on another device, before any request, is never foreign", async () => {
    const { alice, other, before, start } = await twoDevices();
    for (const teamId of TEAMS) {
      for (let i = 0; i < REQUESTS; i++) {
        start();
        before(i, () => other.vault.rekey(teamId));
        expect(await alice.vault.warnings(), `${teamId} before request ${i}`).toEqual([]);
      }
    }
  });

  it("nor are two re-keys, the second before any later request, the re-check included", async () => {
    const { alice, other, before, start } = await twoDevices();
    for (let i = 3; i < REQUESTS; i++) {
      for (let j = i + 1; j <= REQUESTS + 1; j++) {
        start();
        before(i, () => other.vault.rekey("team-3"));
        before(j, () => other.vault.rekey("team-3"));
        expect(await alice.vault.warnings(), `before requests ${i} and ${j}`).toEqual([]);
      }
    }
  });

  it.each(["secureAccount", "a phrase replacement"])("nor is %s", async (operation) => {
    for (let i = 0; i < REQUESTS; i++) {
      const { alice, other, before, start } = await twoDevices();
      start();
      before(i, () =>
        operation === "secureAccount" ? other.vault.secureAccount({ phrase: alice.recoveryPhrase }) : replacePhrase(other.vault, { currentPin: "1234" }),
      );
      expect(await codes(alice.vault), `before request ${i}`).not.toContain("foreign-member-keys");
    }
  }, 60_000);

  const foreign = (...teamIds: string[]) => [{ code: "foreign-member-keys", teamIds, action: "secureAccount" }];
  async function inThreeTeams() {
    const w = world();
    const alice = await w.account("alice");
    for (const teamId of TEAMS) await alice.vault.createTeam(teamId);
    return alice;
  }
  const bait = (alice: Device, teamId: string) =>
    alice.store.commit([{ op: "create", key: own(teamId, 2), record: { ...forgeMemberKeys("alice", 2, strangerKeys()), teamId } }]);

  it("keys someone else published are reported in every team, after the re-check too", async () => {
    const alice = await inThreeTeams();
    await bait(alice, "team-1");
    await bait(alice, "team-3");
    expect(await alice.vault.warnings()).toEqual(foreign("team-1", "team-3"));
  });

  it("records the server withholds, garbles, swaps or repeats report that team only", async () => {
    const alice = await inThreeTeams();
    const { store, vault } = alice;
    const wraps = await store.list({ type: "member-keys-wrap", accountId: "alice", accountKeyVersion: 1 });
    const other = await store.get(own("team-1"));
    const cases: [string, () => unknown][] = [
      ["published keys withheld", () => store.drop(own("team-2"))],
      ["published keys garbled", () => store.replace(own("team-2"), { accountId: "alice", memberKeysVersion: 1 })],
      ["published keys garbled in the list alone", () => store.replaceInList(published("team-2"), { memberKeysVersion: 1 }, { accountId: "alice", memberKeysVersion: 1 })],
      ["another team's keys", () => store.replace(own("team-2"), other)],
      ["a garbled newer record", () => store.addToList(published("team-2"), { accountId: "alice", memberKeysVersion: 2 })],
      ["a wrap listed twice", () => store.addToList({ type: "member-keys-wrap" }, wraps.find((r) => (r as { teamId: string }).teamId === "team-2"))],
    ];
    for (const [name, tamper] of cases) {
      store.reset();
      tamper();
      expect(await vault.warnings(), name).toEqual(foreign("team-2"));
    }
    // Well signed, for its own team: only the comparison with the held keys refuses it.
    store.reset().replace(own("team-1"), forgeMemberKeys("alice", 1, strangerKeys()));
    expect(await vault.warnings()).toEqual(foreign("team-1"));
  });

  it("the newest wrap withheld is reported, and a published record the list hides or repeats is asked for by its identity", async () => {
    const alice = await inThreeTeams();
    const { store, vault } = alice;
    store.hideInList(published("team-2"), { memberKeysVersion: 1 });
    expect(await vault.warnings()).toEqual([]);
    store.reset().addToList(published("team-2"), await store.get(own("team-2")));
    expect(await vault.warnings()).toEqual([]);
    // Another record at the same version, listed first: neither is picked, the one served by identity is.
    const list = store.list.bind(store);
    const other = { ...forgeMemberKeys("alice", 1, strangerKeys()), teamId: "team-2" };
    store.reset();
    store.list = async (query) => (query.type === "member-keys" && query.teamId === "team-2" ? [other, ...(await list(query))] : list(query));
    expect(await vault.warnings()).toEqual([]);
    store.list = list;
    // Listed once, the record is taken from the list, here and by a re-key (D-74): what `get` serves is never read (review 087 B).
    const get = store.get.bind(store);
    store.get = async (key) => (key.type === "member-keys" ? { junk: true } : get(key));
    expect(await vault.warnings()).toEqual([]);
    // Not listed, it is what `get` serves that is checked.
    store.reset().hideInList(published("team-2"), { memberKeysVersion: 1 });
    await expect(vault.rekey("team-2")).rejects.toSatisfy((e) => isConvoyError(e, "MALFORMED_RECORD") || isConvoyError(e, "TRUST_FAILURE"));
    store.get = get;
    // Listed once with other keys, it is refused, and nothing is written.
    store.reset();
    store.list = async (query) => (query.type === "member-keys" && query.teamId === "team-2" ? [other] : list(query));
    const commits = store.commits.length;
    await expect(vault.rekey("team-2")).rejects.toSatisfy((e) => isConvoyError(e, "TRUST_FAILURE"));
    expect(store.commits.length).toBe(commits);
    store.list = list;
    store.reset().addToList({ type: "member-keys-wrap" }, { junk: true }).addToList(published("team-2"), { junk: true });
    expect(await vault.warnings()).toEqual([]);
    store.reset();
    await vault.rekey("team-2");
    store.drop({ type: "member-keys-wrap", teamId: "team-2", memberKeysVersion: 2 });
    expect(await vault.warnings()).toEqual(foreign("team-2"));
  });

  it("a store error rejects the call, never a partial answer", async () => {
    const { store, vault } = await inThreeTeams();
    store.failOn(published("team-3"));
    await expect(vault.warnings()).rejects.toSatisfy((e) => isConvoyError(e, "STORE_ERROR"));
    // The read by identity too, for a record the list hides.
    store.reset().hideInList(published("team-3"), { memberKeysVersion: 1 }).failOn(own("team-3"));
    await expect(vault.warnings()).rejects.toSatisfy((e) => isConvoyError(e, "STORE_ERROR"));
  });

  it("Limit (D-60): a server that withholds a team's wraps, from the start or from the second listing on, hides its warning (review 087 A)", async () => {
    const alice = await inThreeTeams();
    await bait(alice, "team-1");
    await bait(alice, "team-2");
    const list = alice.store.list.bind(alice.store);
    for (const from of [1, 2]) {
      let listings = 0;
      alice.store.list = async (query) => {
        const records = await list(query);
        if (query.type !== "member-keys-wrap" || ++listings < from) return records;
        return records.filter((r) => (r as { teamId: string }).teamId !== "team-1");
      };
      expect(await alice.vault.warnings(), `from listing ${from}`).toEqual(foreign("team-2"));
    }
  });
});
