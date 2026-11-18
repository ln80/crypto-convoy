/**
 * SP-10, SP-11, SP-23: securing an account after a misused device (D-36), also with the
 * PIN budget spent (D-40).
 * SP-12: keys a session thief published don't block its re-keys (D-43).
 * SP-11: securing with a new phrase retires the leaked one (D-45).
 * SP-11: every team the rotation re-wraps is re-keyed (review 059 C); a duplicated wrap is refused (review 059 D).
 * SP-23: after it, an owner's own approval counts only its newest bundle (review 061 A), and reconcile only a proven one (review 063 A).
 * SP-22: it never re-wraps a pending re-key, so a proven one copied while pending never comes back (review 065 A).
 * SP-11: a missing recovery wrap never hides the other warnings (review 061 C).
 * Threats: TH-10, TH-11, TH-12, TH-44, TH-46, TH-47.
 */
import { describe, expect, it } from "vitest";
import { deriveRecoveryKeys } from "../../src/account/recovery-key.js";
import { vaultInternals } from "../../src/account/vault.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { world } from "../support/fixtures.js";
import { accessOf, bundleOf, forgeMemberKeys, forgeVersion, strangerKeys } from "../support/forge.js";
import { keysHandle, team } from "../support/teams.js";
import { sessionInternals } from "../../src/team/session.js";
import { createMemberKeys, memberKeysToJson } from "../../src/records/member-keys.js";


const code = (c: string) => expect.objectContaining({ code: c });

describe("SP-10 / SP-11 / SP-23: secureAccount", () => {
  it("after secureAccount and an owner's reconcile, keys copied from the device open nothing new", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const bob = members.bob!;
    const copied = { bundle: await bundleOf(bob.vault), accountKey: vaultInternals(bob.vault).account().key.slice() };

    // From a device the thief never touched.
    const clean = await w.device("bob");
    await clean.vault.recover(bob.recoveryPhrase, "1111");
    expect(await clean.vault.secureAccount({ phrase: bob.recoveryPhrase, newPin: "2222" })).toEqual({ rekeyed: ["team-1"], failed: [] });

    // Every other device is cut, and the old PIN is gone.
    bob.vault.lock();
    await expect(bob.vault.unlock()).rejects.toEqual(code("DEVICE_NOT_REGISTERED"));
    await expect((await w.device("bob")).vault.unlockWithPin("1111")).rejects.toEqual(code("WRONG_CREDENTIAL"));

    const report = await aliceTeam.owner().reconcile(["alice", "bob"]);
    expect(report).toMatchObject({ rotatedTo: 3, approvedRekeys: ["bob"], needsHuman: [] });
    const access = (await accessOf(clean.store, "bob", 3))!;
    expect(() => access.open(copied.bundle.pairs.encryption)).toThrow(code("DECRYPTION_FAILED"));
    expect((await clean.vault.openTeam("team-1")).state).toBe("ready");
    expect(Buffer.from(vaultInternals(clean.vault).account().key).equals(Buffer.from(copied.accountKey))).toBe(false);
  });

  it("reports a team that failed to re-key; a retry with the phrase completes it", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    await bob.vault.createTeam("team-2");
    let failOnce = true;
    bob.store.onCommit((ops) => {
      if (failOnce && ops.some((op) => op.op === "create" && op.key.type === "member-keys" && op.key.teamId === "team-2")) {
        failOnce = false;
        throw new Error("network");
      }
    });
    const report = await bob.vault.secureAccount({ phrase: bob.recoveryPhrase, newPin: "2222" });
    expect(report).toEqual({ rekeyed: ["team-1"], failed: ["team-2"] });
    await bob.vault.rekey("team-2", { phrase: bob.recoveryPhrase });
    expect((await bundleOf(bob.vault, "team-2")).published.recoverySignature).toBeDefined();
  });

  it("refuses a phrase that isn't the account's before changing anything", async () => {
    const { members, w } = await team("bob");
    const { recoveryPhrase: other } = await w.account("mallory");
    await expect(members.bob!.vault.secureAccount({ phrase: other, newPin: "2222" })).rejects.toEqual(code("WRONG_CREDENTIAL"));
    expect(await members.bob!.store.getAccountKeyVersion("bob")).toBe(1);
  });

  it("TH-44: with the PIN budget spent, the phrase alone cuts the thief's PIN and devices (D-40)", async () => {
    const w = world({ budget: 5 });
    const alice = await w.account("alice"); // 2 evaluations: setup and the recovery setup's PIN check (D-61)
    // A thief holding the session and the PIN sets their own PIN, then spends the rest of the budget.
    await alice.vault.changePin("6666", { currentPin: "1234" }); // 3 (the check), 4 (the new wrap)
    const guesses = await w.device("alice");
    await expect(guesses.vault.unlockWithPin("0000")).rejects.toEqual(code("WRONG_CREDENTIAL")); // 5
    await expect(guesses.vault.unlockWithPin("0001")).rejects.toEqual(code("PIN_RATE_LIMITED"));

    // The user recovers on a clean device: unlocked and registered, but the PIN can't change.
    const clean = await w.device("alice");
    await expect(clean.vault.recover(alice.recoveryPhrase, "1111")).rejects.toEqual(code("PIN_RATE_LIMITED"));
    expect(clean.vault.isUnlocked).toBe(true);
    await expect(clean.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "1111" })).rejects.toEqual(code("PIN_RATE_LIMITED"));
    expect(await clean.store.getAccountKeyVersion("alice")).toBe(1); // nothing written

    // The phrase alone: the thief's PIN and devices stop working, with no evaluation spent.
    await clean.vault.secureAccount({ phrase: alice.recoveryPhrase });
    expect(await clean.vault.status()).toMatchObject({ account: "unlocked", pin: "not-set-up", recovery: "set-up" });
    expect(await clean.vault.warnings()).toContainEqual({ code: "pin-not-set-up", teamIds: [], action: "changePin" });
    alice.vault.lock();
    await expect(alice.vault.unlock()).rejects.toEqual(code("DEVICE_NOT_REGISTERED"));
    const before = w.oprf.attempts("alice");
    await expect((await w.device("alice")).vault.unlockWithPin("6666")).rejects.toEqual(code("PIN_NOT_SET_UP"));
    expect(w.oprf.attempts("alice")).toBe(before);

    // Once the budget allows, the user sets a PIN: it is created, not replaced.
    w.oprf.resetBudget("alice");
    await clean.vault.changePin("2222", { phrase: alice.recoveryPhrase });
    expect((await clean.vault.status()).pin).toBe("set-up");
    await (await w.device("alice")).vault.unlockWithPin("2222");
  });

  it("refuses a rotation without the phrase (D-41)", async () => {
    const w = world();
    const alice = await w.account("alice");
    await expect(alice.vault.rotate({ newPin: "2222" } as never)).rejects.toEqual(code("MALFORMED_RECORD"));
    expect(await alice.store.getAccountKeyVersion("alice")).toBe(1);
  });

  it("TH-47: keys a session thief published before secureAccount don't block its re-keys or their approval (D-43)", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const bob = members.bob!;
    await bob.store.commit([{ op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 }, record: forgeMemberKeys("bob", 2, strangerKeys()) }]);
    const clean = await w.device("bob");
    await clean.vault.recover(bob.recoveryPhrase, "2222");
    expect(await clean.vault.secureAccount({ phrase: bob.recoveryPhrase })).toEqual({ rekeyed: ["team-1"], failed: [] });
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ approvedRekeys: ["bob"] });
    expect((await clean.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("TH-11: with a new phrase, the leaked one opens nothing, and every re-key is proven and approved (D-45)", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const bob = members.bob!;
    const { recoveryPhrase: newPhrase } = bob.vault.beginRecoverySetup();
    expect(await bob.vault.secureAccount({ phrase: bob.recoveryPhrase, newPhrase, newPin: "2222" })).toEqual({ rekeyed: ["team-1"], failed: [] });

    // The new keys carry the new phrase's recovery key, proven by the old one.
    const rekeyed = await bundleOf(bob.vault);
    expect(Buffer.from(rekeyed.published.recoveryPublicKey).equals(Buffer.from(deriveRecoveryKeys(cc1, "bob", newPhrase).signing.publicKey))).toBe(true);
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ approvedRekeys: ["bob"] });
    expect((await bob.vault.openTeam("team-1")).state).toBe("ready");
    expect(await bob.vault.warnings()).toEqual([]);

    // Whoever knows the old phrase opens nothing; the new one recovers.
    await expect((await w.device("bob")).vault.recover(bob.recoveryPhrase, "3333")).rejects.toEqual(code("WRONG_CREDENTIAL"));
    await (await w.device("bob")).vault.recover(newPhrase, "3333");
  });

  it("refuses a new phrase that isn't the one shown, or without one shown, before writing anything (D-45)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    const shown = bob.vault.beginRecoverySetup().recoveryPhrase;
    const other = (await team("x")).members.x!.recoveryPhrase;
    await expect(bob.vault.secureAccount({ phrase: bob.recoveryPhrase, newPhrase: other })).rejects.toEqual(code("WRONG_CREDENTIAL"));
    await expect(bob.vault.secureAccount({ phrase: other, newPhrase: shown })).rejects.toEqual(code("WRONG_CREDENTIAL"));
    bob.vault.lock();
    await bob.vault.unlock();
    await expect(bob.vault.secureAccount({ phrase: bob.recoveryPhrase, newPhrase: shown })).rejects.toEqual(code("WRONG_CREDENTIAL"));
    expect(await bob.store.getAccountKeyVersion("bob")).toBe(1);
  });

  it("TH-17: a single owner's own reconcile approves its re-key, and the copied owner key can't sign any more (D-47)", async () => {
    const { members, w } = await team("bob");
    const alice = members.alice!;
    const copied = await bundleOf(alice.vault);
    const clean = await w.device("alice");
    await clean.vault.recover(alice.recoveryPhrase, "1111");
    await clean.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" });
    const session = await clean.vault.openTeam("team-1");
    expect(await session.owner().reconcile(["alice", "bob"])).toMatchObject({ approvedRekeys: ["alice"], needsHuman: [] });

    // A rotation signed with the copied owner key is refused by every member.
    const version = session.currentVersion + 1;
    const thief = { accountId: "alice", keys: copied.pairs, published: copied.published };
    members.bob!.store.fork("team-1", version, await forgeVersion(clean.store, { version, owners: [thief], signer: thief }));
    expect((await members.bob!.vault.openTeam("team-1")).failure).toEqual(expect.objectContaining({ code: "TRUST_FAILURE", reason: "not_an_owner" }));
  });
});

describe("SP-11 / SP-23: secureAccount reports the product's teams whose keys were removed (D-60, review 019 B)", () => {
  it("a team whose wrap a thief deleted is reported failed, and a proven re-key with an owner's anchor ends the stolen keys", async () => {
    const { w, members } = await team("bob");
    const bob = members.bob!;
    // A thief on bob's unlocked device copies the bundle, then deletes its wrap through the session.
    const stolen = await bundleOf(bob.vault);
    await bob.store.commit([{ op: "delete", key: { type: "member-keys-wrap", accountId: "bob", teamId: "team-1", memberKeysVersion: 1, accountKeyVersion: 1 } }]);

    const clean = await w.device("bob");
    await clean.vault.recover(bob.recoveryPhrase, "5678");
    expect(await clean.vault.secureAccount({ phrase: bob.recoveryPhrase, newPin: "9999", teamIds: ["team-1", "team-1"] })).toEqual({ rekeyed: [], failed: ["team-1"] });

    // The repair: an owner's anchor, and the phrase that proves the re-key against the held keys.
    const aliceTeam = await members.alice!.vault.openTeam("team-1");
    await clean.vault.rekey("team-1", { phrase: bob.recoveryPhrase, anchor: (await aliceTeam.inviteAnchor()) });
    const { rotatedTo } = await aliceTeam.owner().reconcile(["alice", "bob"]);
    expect(await accessOf(members.alice!.store, "bob", rotatedTo!)).not.toBeNull();
    const access = (await accessOf(members.alice!.store, "bob", rotatedTo!))!;
    expect(() => access.open(stolen.pairs.encryption)).toThrow();
    // And bob opens the team again from the new keys' floor (review 022 B).
    expect((await clean.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("lists the teams before rotating: a store error afterwards fails that team, reported, never the whole call (review 030 A)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    // Every read of the wraps fails once the rotation is written.
    bob.store.onCommit((ops) => {
      if (ops.some((op) => op.op === "set-account-key-version")) bob.store.failOn({ type: "member-keys-wrap" });
    });
    expect(await bob.vault.secureAccount({ phrase: bob.recoveryPhrase, newPin: "5678" })).toEqual({ rekeyed: [], failed: ["team-1"] });
    bob.store.reset();
    expect(await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase })).toBeUndefined();
  });

  it("a team created after keys were published for its id names the version its keys took (§6.3, review 030 B)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    // A session publishes keys under bob's account for an id bob will use.
    const keys = strangerKeys();
    const record = createMemberKeys(cc1, {
      teamId: "team-9", accountId: "bob", memberKeysVersion: 1, signingPublicKey: keys.signing.publicKey,
      encryptionPublicKey: keys.encryption.publicKey, recoveryPublicKey: keys.signing.publicKey, createdAt: 1,
    }, keys.signing.secretKey);
    await bob.store.commit([{ op: "create", key: { type: "member-keys", teamId: "team-9", accountId: "bob", memberKeysVersion: 1 }, record: memberKeysToJson(record) }]);
    await bob.vault.createTeam("team-9");
    const session = await bob.vault.openTeam("team-9");
    expect(session.state).toBe("ready");
    expect((await bundleOf(bob.vault, "team-9")).memberKeysVersion).toBe(2);
  });

  it("createTeam takes its vault anchor from the version it wrote, not from a read-back the server can withhold (review 032 D)", async () => {
    const { members } = await team();
    const alice = members.alice!;
    alice.store.drop({ type: "member-keys-wrap", teamId: "team-9" });
    await alice.vault.createTeam("team-9");
    alice.store.reset();
    expect((await alice.vault.openTeam("team-9")).state).toBe("ready");
  });

  it("refuses teamIds that aren't ids, before anything is written", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    await expect(bob.vault.secureAccount({ phrase: bob.recoveryPhrase, teamIds: [""] })).rejects.toEqual(code("MALFORMED_RECORD"));
    expect(await bob.store.getAccountKeyVersion("bob")).toBe(1);
  });

  it("re-keys every team the rotation re-wrapped, also one the server hid from the first listing (review 059 C)", async () => {
    const w = world();
    const alice = await w.account("alice");
    await alice.vault.createTeam("team-1");
    const list = alice.store.list.bind(alice.store);
    let wrapLists = 0;
    alice.store.list = async (query) => {
      const records = await list(query);
      return query.type === "member-keys-wrap" && wrapLists++ === 0 ? records.filter((r) => (r as { teamId: string }).teamId !== "team-1") : records;
    };
    expect(await alice.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" })).toEqual({ rekeyed: ["team-1"], failed: [] });
  });

  it("a wrap listed twice is refused, never deleted by the vault, and securing still runs (review 059 D)", async () => {
    const w = world();
    const alice = await w.account("alice");
    await alice.vault.createTeam("team-1");
    const own = (await alice.store.list({ type: "member-keys-wrap", accountId: "alice", accountKeyVersion: 1 }))[0]!;
    alice.store.addToList({ type: "member-keys-wrap" }, own);
    const deletes: unknown[] = [];
    alice.store.onCommit((ops) => deletes.push(...ops.filter((op) => op.op === "delete" || op.op === "replace")));
    const session = await alice.vault.openTeam("team-1");
    expect(session.state).toBe("unverified");
    expect(deletes).toEqual([]);
    expect(await alice.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" })).toEqual({ rekeyed: ["team-1"], failed: [] });
  });

  it("after secureAccount, an owner's reconcile never approves a thief's re-wrapped keys when the server hides the new ones (review 061 A)", async () => {
    const { members, w } = await team("bob");
    const alice = members.alice!;
    // A thief on alice's unlocked device publishes keys of their own making, with their wrap.
    await alice.vault.rekey("team-1");
    // From a clean device: every wrap that opens is re-wrapped, the thief's included, then the team is re-keyed.
    const clean = await w.device("alice");
    await clean.vault.recover(alice.recoveryPhrase, "1111");
    await clean.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" });
    const session = await clean.vault.openTeam("team-1");
    const newest = Math.max(...sessionInternals(session).ownKeys().map((k) => k.memberKeysVersion));
    expect(newest).toBe(3);

    // The server leaves the new keys out of lists: the thief's v2 reads as alice's newest.
    clean.store.hideInList({ type: "member-keys" }, { accountId: "alice", memberKeysVersion: 3 });
    const commits = clean.store.commits.length;
    const report = await session.owner().reconcile(["alice", "bob"]);
    expect(report.approvedRekeys).toEqual([]);
    expect(report.needsHuman).toContainEqual(expect.objectContaining({ accountId: "alice", reason: "owner-rekey" }));
    expect(clean.store.commits.length).toBe(commits);
    // Approving them by hand is refused too: the session's newest bundle is v3.
    const thiefs = await keysHandle(session, "alice", 2);
    await expect(session.owner().approve([thiefs])).rejects.toMatchObject({ code: "TRUST_FAILURE", reason: "key_mismatch" });
    expect(clean.store.commits.length).toBe(commits);
  });

  it("deleting the recovery wrap never hides foreign-member-keys (review 061 C)", async () => {
    const { members } = await team("bob");
    const bob = members.bob!;
    await bob.store.commit([
      { op: "create", key: { type: "member-keys", teamId: "team-1", accountId: "bob", memberKeysVersion: 2 }, record: forgeMemberKeys("bob", 2, strangerKeys()) },
    ]);
    // A session may delete the account's own private records (server contract rule 3).
    await bob.store.commit([{ op: "delete", key: { type: "account-key-wrap", accountId: "bob", accountKeyVersion: 1, method: "recovery" } }]);
    const codes = (await bob.vault.warnings()).map((w) => w.code);
    expect(codes).toContain("recovery-not-set-up");
    expect(codes).toContain("foreign-member-keys");
  });

  it("after secureAccount, hiding the new wrap too never brings a thief's unproven keys back through reconcile (review 063 A)", async () => {
    const { members, w } = await team("bob");
    const alice = members.alice!;
    await alice.vault.rekey("team-1"); // a thief's keys, with their wrap
    const clean = await w.device("alice");
    await clean.vault.recover(alice.recoveryPhrase, "1111");
    await clean.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" });
    // The server leaves the new wrap and keys out of lists; the thief's bundle, pending, wasn't re-wrapped (review 065 A).
    clean.store.hideInList({ type: "member-keys-wrap" }, { memberKeysVersion: 3 });
    clean.store.hideInList({ type: "member-keys" }, { accountId: "alice", memberKeysVersion: 3 });
    const session = await clean.vault.openTeam("team-1");
    expect(sessionInternals(session).ownKeys().map((k) => k.memberKeysVersion)).toEqual([1]);
    const commits = clean.store.commits.length;
    const report = await session.owner().reconcile(["alice", "bob"]);
    expect(report.approvedRekeys).toEqual([]);
    expect(report.needsHuman).toContainEqual(expect.objectContaining({ accountId: "alice", reason: "owner-rekey", proof: "none" }));
    expect(clean.store.commits.length).toBe(commits);
  });

  it("after secureAccount, a proven re-key copied while pending never comes back when the new keys are hidden (review 065 A)", async () => {
    const { members, w } = await team("bob");
    const alice = members.alice!;
    await alice.vault.rekey("team-1", { phrase: alice.recoveryPhrase }); // proven, pending: the thief copies it
    const copied = await bundleOf(alice.vault, "team-1");
    expect(copied.published.memberKeysVersion).toBe(2);
    const clean = await w.device("alice");
    await clean.vault.recover(alice.recoveryPhrase, "1111");
    await clean.vault.secureAccount({ phrase: alice.recoveryPhrase, newPin: "2222" });
    clean.store.hideInList({ type: "member-keys-wrap" }, { memberKeysVersion: 3 });
    clean.store.hideInList({ type: "member-keys" }, { accountId: "alice", memberKeysVersion: 3 });
    const session = await clean.vault.openTeam("team-1");
    // The pending bundle wasn't re-wrapped: the session holds only what the roster held.
    expect(sessionInternals(session).ownKeys().map((k) => k.memberKeysVersion)).toEqual([1]);
    const commits = clean.store.commits.length;
    const report = await session.owner().reconcile(["alice", "bob"]);
    expect(report.approvedRekeys).toEqual([]);
    expect(report.needsHuman).toContainEqual(expect.objectContaining({ accountId: "alice", reason: "owner-rekey" }));
    expect(clean.store.commits.length).toBe(commits);
  });

  it("after secureAccount, a member's copied pending re-key approved over a hidden newer one leaves the member's device not ready (review 065 A)", async () => {
    const { members, aliceTeam, w } = await team("bob");
    const bob = members.bob!;
    await bob.vault.rekey("team-1", { phrase: bob.recoveryPhrase });
    const clean = await w.device("bob");
    await clean.vault.recover(bob.recoveryPhrase, "1111");
    await clean.vault.secureAccount({ phrase: bob.recoveryPhrase, newPin: "2222" });
    members.alice!.store.hideInList({ type: "member-keys" }, { accountId: "bob", memberKeysVersion: 3 });
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 3, approvedRekeys: ["bob"] });
    // The server chose the copied keys; the device that secured the account doesn't hold them, and says so.
    expect((await clean.vault.openTeam("team-1")).state).not.toBe("ready");
    members.alice!.store.reset();
    expect(await aliceTeam.owner().reconcile(["alice", "bob"])).toMatchObject({ rotatedTo: 4, approvedRekeys: ["bob"] });
    expect((await clean.vault.openTeam("team-1")).state).toBe("ready");
  });
});
