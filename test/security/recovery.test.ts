/**
 * SP-19: Recovering an account requires authorized material.
 * Threats: TH-11, TH-18, TH-05.
 */
import { describe, expect, it } from "vitest";
import { accountKeyWrapToJson, createAccountKeyWrap } from "../../src/records/account-key-wrap.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { MemoryLocalKeyStore } from "../../src/testing/index.js";
import { createVault } from "../../src/account/vault.js";
import type { OprfService, RecordStore, WriteOp } from "../../src/ports.js";
import { ContentStore, addParts, read } from "../support/content-store.js";
import { FAST, replacePhrase, world } from "../support/fixtures.js";
import { outsider, servedKey } from "../support/link-client.js";
import { team } from "../support/teams.js";

const code = (c: string) => expect.objectContaining({ code: c });

describe("SP-19: only authorized material opens the account key", () => {
  it("each authorized path succeeds: device, PIN with evaluation, phrase", async () => {
    const w = world();
    const laptop = await w.account("alice");
    laptop.vault.lock();
    await laptop.vault.unlock();
    await (await w.device("alice")).vault.unlockWithPin("1234");
    await (await w.device("alice")).vault.recover(laptop.recoveryPhrase, "4321");
  });

  it("the phrase works when the PIN budget is spent; only the new PIN waits", async () => {
    const w = world({ budget: 2 });
    const laptop = await w.account("alice"); // spends both: setup and the recovery setup's PIN check (D-61)
    const phone = await w.device("alice");
    await expect(phone.vault.recover(laptop.recoveryPhrase, "4321")).rejects.toEqual(code("PIN_RATE_LIMITED"));
    expect(phone.vault.isUnlocked).toBe(true);
    phone.vault.lock();
    await phone.vault.unlock();
  });

  it("the server can't make a client accept an account key it forged", async () => {
    const w = world();
    const alice = await w.account("alice");
    const forged = (method: "pin" | "recovery") =>
      accountKeyWrapToJson(
        createAccountKeyWrap(
          cc1,
          {
            accountId: "alice",
            accountKeyVersion: 1,
            method,
            ...(method === "pin" ? { kdf: { salt: cc1.randomBytes(16), opslimit: 2, memlimit: 64 * 1024 * 1024, oprfKeyId: 1 } } : {}),
          },
          cc1.randomBytes(32),
          cc1.randomBytes(32),
          method === "recovery" ? cc1.signingKeyPair(cc1.randomBytes(32)).publicKey : undefined,
        ),
      );

    const byPin = await w.device("alice");
    byPin.store.replace({ type: "account-key-wrap", method: "pin" }, forged("pin"));
    await expect(byPin.vault.unlockWithPin(alice.pin)).rejects.toEqual(code("WRONG_CREDENTIAL"));

    const byPhrase = await w.device("alice");
    byPhrase.store.replace({ type: "account-key-wrap", method: "recovery" }, forged("recovery"));
    await expect(byPhrase.vault.recover(alice.recoveryPhrase, "1")).rejects.toEqual(code("WRONG_CREDENTIAL"));
  });

  it("a revoked device and an old phrase fail", async () => {
    const w = world();
    const laptop = await w.account("alice");
    const [entry] = await laptop.vault.listDevices();
    await laptop.vault.revokeDevice(entry!.deviceId);
    await replacePhrase(laptop.vault, { currentPhrase: laptop.recoveryPhrase });
    laptop.vault.lock();
    await expect(laptop.vault.unlock()).rejects.toEqual(code("DEVICE_NOT_REGISTERED"));
    await expect((await w.device("alice")).vault.recover(laptop.recoveryPhrase, "1")).rejects.toEqual(code("WRONG_CREDENTIAL"));
  });

  it("a device with stored state refuses an older account key version", async () => {
    const w = world();
    const laptop = await w.account("alice");
    const phone = await w.device("alice");
    await phone.vault.unlockWithPin("1234");
    await laptop.vault.rotate({ phrase: laptop.recoveryPhrase, newPin: "1234" });
    await phone.vault.unlockWithPin("1234");
    phone.store.accountVersion(1);
    phone.vault.lock();
    await expect(phone.vault.unlockWithPin("1234")).rejects.toEqual(expect.objectContaining({ code: "TRUST_FAILURE", reason: "rollback" }));
  });

  it("Limit: a device with no stored state adopts a retired version the server kept", async () => {
    const w = world();
    const laptop = await w.account("alice");
    await laptop.vault.rotate({ phrase: laptop.recoveryPhrase, newPin: "1234" });
    // The retired version made current again (a server that kept it, or a support restore, TH-48); an honest
    // server refuses wraps at a retired version, so the device registers only where the server serves that one (D-58).
    w.server.restoreVersion("alice", 1);
    const fresh = await w.device("alice", { localKeys: new MemoryLocalKeyStore() });
    await fresh.vault.unlockWithPin("1234");
    expect(fresh.vault.isUnlocked).toBe(true);
  });
});

/** A store over records the user was given, with no server behind it: reads only, writes kept aside (D-70). */
function exportedStore(source: RecordStore) {
  const writes: WriteOp[][] = [];
  const store: RecordStore = {
    get: (key) => source.get(key),
    list: (query) => source.list(query),
    getAccountKeyVersion: (accountId) => source.getAccountKeyVersion(accountId),
    commit: async (ops) => void writes.push([...ops]),
  };
  return { store, writes };
}

const noOprf: OprfService = { evaluate: () => Promise.reject(new Error("no server")) };

async function offlineVault(w: ReturnType<typeof world>, accountId: string) {
  const { store, writes } = exportedStore(w.server.as(accountId));
  const local = new MemoryLocalKeyStore();
  const vault = await createVault({ store, oprf: noOprf, deviceKeys: local, anchors: local, clock: w.clock, settings: FAST }, accountId);
  return { vault, writes, local };
}

describe("SP-19, D-70: the phrase unlocks without writing", () => {
  it("opens the account, the team and a submission from a store that only serves records, and writes nothing", async () => {
    const { w, members, aliceTeam } = await team("bob");
    await aliceTeam.owner().rotate({ keep: ["alice", "bob"] });
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const draft = (await outsider()).beginSubmission(linkKey, "team-1", "inbox-1", await servedKey(aliceTeam, "inbox-1"));
    addParts(draft, content, "sub-1", ["answers", "file"]);
    const record = await draft.seal("sub-1");

    const offline = await offlineVault(w, "alice");
    await offline.vault.unlockWithPhrase(members.alice!.recoveryPhrase);
    expect(offline.vault.isUnlocked).toBe(true);
    expect(offline.writes).toEqual([]);
    expect(await offline.local.getDevice("alice")).toBeNull();
    expect(await offline.local.getAccountKeyVersion("alice")).toBe(1);

    const session = await offline.vault.openTeam("team-1");
    expect(session.state).toBe("ready");
    const opened = await session.openSubmission("inbox-1", "sub-1", record);
    expect(read(await opened.part(0, content.get("sub-1", 0)))).toBe("answers");
    expect(read(await opened.part(1, content.get("sub-1", 1)))).toBe("file");
    // Nothing reached the server: what the vault wrote while opening the team stayed in the exported store's hands.
    expect(await w.server.as("alice").list({ type: "account-key-wrap", accountId: "alice", accountKeyVersion: 1 })).toHaveLength(3);
  });

  it("a member whose floor is behind opens with a store that refuses every write (review 086 B)", async () => {
    const { w, members, aliceTeam } = await team("bob");
    await aliceTeam.owner().rotate({ keep: ["alice", "bob"] });
    await aliceTeam.owner().rotate({ keep: ["alice", "bob"] });
    const { store: base, writes } = exportedStore(w.server.as("bob"));
    const store: RecordStore = { ...base, commit: async (ops) => { await base.commit(ops); throw new Error("read only"); } };
    const local = new MemoryLocalKeyStore();
    const vault = await createVault({ store, oprf: noOprf, deviceKeys: local, anchors: local, clock: w.clock, settings: FAST }, "bob");
    await vault.unlockWithPhrase(members.bob!.recoveryPhrase);
    const session = await vault.openTeam("team-1");
    // The vault tried to move bob's floor; the refusal costs the upkeep only.
    expect(writes.length).toBeGreaterThan(0);
    expect(session.state).toBe("ready");
  });

  it("a wrong phrase, an old phrase and an account without recovery are refused", async () => {
    const w = world();
    const alice = await w.account("alice");
    const offline = await offlineVault(w, "alice");
    const other = (await w.account("bob")).recoveryPhrase;
    await expect(offline.vault.unlockWithPhrase(other)).rejects.toEqual(code("WRONG_CREDENTIAL"));
    await expect(offline.vault.unlockWithPhrase("not a phrase")).rejects.toEqual(code("WRONG_CREDENTIAL"));
    await replacePhrase(alice.vault, { currentPhrase: alice.recoveryPhrase });
    await expect((await offlineVault(w, "alice")).vault.unlockWithPhrase(alice.recoveryPhrase)).rejects.toEqual(code("WRONG_CREDENTIAL"));

    const carol = await w.device("carol");
    await carol.vault.setup("1234");
    await expect((await offlineVault(w, "carol")).vault.unlockWithPhrase(alice.recoveryPhrase)).rejects.toEqual(code("RECOVERY_NOT_SET_UP"));
  });

  it("a recovery wrap naming another key opens with the real phrase and is reported (D-56)", async () => {
    const w = world();
    const alice = await w.account("alice");
    const key = { type: "account-key-wrap", accountId: "alice", accountKeyVersion: 1, method: "recovery" } as const;
    const stored = (await alice.store.get(key)) as Record<string, { nonce: string; ciphertext: string }>;
    const bytes = Buffer.from(stored.wrappedRecoveryPublicKey!.ciphertext, "base64url");
    bytes[0]! ^= 1;
    const garbled = { ...stored, wrappedRecoveryPublicKey: { ...stored.wrappedRecoveryPublicKey!, ciphertext: bytes.toString("base64url") } };
    await alice.store.commit([{ op: "replace", key, record: garbled }]);

    const offline = await offlineVault(w, "alice");
    await offline.vault.unlockWithPhrase(alice.recoveryPhrase);
    expect(await offline.vault.warnings()).toContainEqual(expect.objectContaining({ code: "recovery-key-mismatch" }));
  });

  it("keeps the device's version check: an older account key version is refused (SP-07)", async () => {
    const w = world();
    const alice = await w.account("alice");
    const offline = await offlineVault(w, "alice");
    await offline.vault.unlockWithPhrase(alice.recoveryPhrase);
    await alice.vault.rotate({ phrase: alice.recoveryPhrase, newPin: "1234" });
    await offline.vault.unlockWithPhrase(alice.recoveryPhrase);
    w.server.restoreVersion("alice", 1);
    offline.vault.lock();
    await expect(offline.vault.unlockWithPhrase(alice.recoveryPhrase)).rejects.toEqual(expect.objectContaining({ code: "TRUST_FAILURE", reason: "rollback" }));
  });
});
