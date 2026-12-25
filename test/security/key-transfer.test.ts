/**
 * SP-02: A team session only holds its own team's keys, also across contexts.
 * Threats: TH-19, TH-39.
 */
import { describe, expect, it, vi } from "vitest";
import { cc1 } from "../../src/suites/cc1/index.js";
import { vaultInternals } from "../../src/account/vault.js";
import { fromBase64url, toBase64url } from "../../src/encoding/base64url.js";
import { createTeamKeyReceiver } from "../../src/team/receiver.js";
import { MemoryLocalKeyStore } from "../../src/testing/index.js";
import { ContentStore, addParts, read } from "../support/content-store.js";
import { TamperingStore } from "../support/fake-store.js";
import { StoreConflictError } from "../../src/errors.js";
import { forgeMemberKeys, strangerKeys } from "../support/forge.js";
import { meter } from "../support/meter.js";
import { team } from "../support/teams.js";

const failed = expect.objectContaining({ code: "DECRYPTION_FAILED" });

async function setup() {
  const t = await team("bob");
  await t.members.alice!.vault.createTeam("team-2");
  const alice = t.members.alice!;
  // The page: its own key store view and its own local storage, no vault.
  const page = { store: t.w.server.as("alice"), anchors: new MemoryLocalKeyStore(), clock: t.w.clock };
  return { ...t, alice, page };
}

describe("SP-02: a team's keys reach only the receiver that asked, for that team", () => {
  it("a split vault and page: the page works with the team, without the account key", async () => {
    const { alice, aliceTeam, page } = await setup();
    const content = new ContentStore();
    await addParts(aliceTeam.beginItem(), content, "item-1", ["from the vault context"]).seal("item-1");

    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const transfer = await alice.vault.exportTeamKeys("team-1", receiver.request);
    const session = await receiver.openTeam(page, transfer);
    expect(session.state).toBe("ready");
    expect(read(await (await session.openItem("item-1")).part(0, content.get("item-1", 0)))).toBe("from the vault context");

    const accountKey = Buffer.from(vaultInternals(alice.vault).account().key);
    expect(Buffer.from(fromBase64url(transfer.slice(1))).includes(accountKey)).toBe(false);
    expect(JSON.stringify(session)).not.toContain(accountKey.toString("base64url"));
  });

  it("another receiver can't open a transfer, and a receiver opens only once", async () => {
    const { alice, page } = await setup();
    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const other = await createTeamKeyReceiver("alice", "team-1");
    const transfer = await alice.vault.exportTeamKeys("team-1", receiver.request);
    await expect(other.openTeam(page, transfer)).rejects.toEqual(failed);
    await receiver.openTeam(page, transfer);
    await expect(receiver.openTeam(page, transfer)).rejects.toEqual(failed);
  });

  it("a transfer of another team, or for another account, is refused", async () => {
    const { alice, page } = await setup();
    const wantsTeam1 = await createTeamKeyReceiver("alice", "team-1");
    await expect(wantsTeam1.openTeam(page, await alice.vault.exportTeamKeys("team-2", wantsTeam1.request))).rejects.toEqual(failed);
    const wantsBob = await createTeamKeyReceiver("bob", "team-1");
    await expect(wantsBob.openTeam(page, await alice.vault.exportTeamKeys("team-1", wantsBob.request))).rejects.toEqual(failed);
  });

  it("a tampered transfer is refused", async () => {
    const { alice, page } = await setup();
    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const bytes = fromBase64url((await alice.vault.exportTeamKeys("team-1", receiver.request)).slice(1));
    bytes[bytes.length - 1]! ^= 1;
    await expect(receiver.openTeam(page, "1" + toBase64url(bytes))).rejects.toEqual(failed);
  });

  it("bundles that don't match the published keys give an unverified session", async () => {
    const { alice, page, w } = await setup();
    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const transfer = await alice.vault.exportTeamKeys("team-1", receiver.request);
    const store = new TamperingStore(w.server.as("alice")).replace({ type: "member-keys", accountId: "alice" }, forgeMemberKeys("alice", 1, strangerKeys()));
    const session = await receiver.openTeam({ ...page, store }, transfer);
    expect(session.state).toBe("unverified");
    expect(session.failure).toEqual(expect.objectContaining({ reason: "key_mismatch" }));
  });

  it("SP-07: a transfer carries the tip the vault verified, even when the server refused the floor's write (review 055 A)", async () => {
    const { w, members, aliceTeam } = await team("bob", "carol");
    // alice rotates carol out: bob's vault must never let a page go below this version.
    await aliceTeam.owner().rotate({ keep: ["alice", "bob"] });
    const bob = members.bob!;
    bob.store.onCommit((ops) => {
      if (ops.some((op) => op.op === "replace" && op.key.type === "member-keys-wrap")) throw new StoreConflictError();
    });
    const receiver = await createTeamKeyReceiver("bob", "team-1");
    const transfer = await bob.vault.exportTeamKeys("team-1", receiver.request);
    const store = new TamperingStore(w.server.as("bob")).rollback("team-1", aliceTeam.currentVersion - 1);
    const session = await receiver.openTeam({ store, anchors: new MemoryLocalKeyStore(), clock: w.clock }, transfer);
    expect(session.state).toBe("unverified");
    expect(session.failure).toEqual(expect.objectContaining({ reason: "rollback" }));
  });

  it("the vault refuses a malformed or low-order request", async () => {
    const { alice } = await setup();
    await expect(alice.vault.exportTeamKeys("team-1", "1" + toBase64url(new Uint8Array(32)))).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    await expect(alice.vault.exportTeamKeys("team-1", "2abc")).rejects.toEqual(expect.objectContaining({ code: "UNSUPPORTED_VERSION" }));
  });

  it("Limit: the vault exports to whoever the integration lets ask", async () => {
    const { alice, page } = await setup();
    const anyone = await createTeamKeyReceiver("alice", "team-1");
    expect((await anyone.openTeam(page, await alice.vault.exportTeamKeys("team-1", anyone.request))).state).toBe("ready");
  });
});

describe("SP-02: an export and a receiver wipe the copies they own (review 076 E, 077 D)", () => {
  it("the export's opened bundles and the receiver's seeds are wiped; the page's session still works", async () => {
    const { alice, aliceTeam, page } = await setup();
    const content = new ContentStore();
    await addParts(aliceTeam.beginItem(), content, "item-1", ["kept working"]).seal("item-1");
    const wiped: Uint8Array[] = [];
    const wipe = cc1.wipe.bind(cc1);
    const spy = vi.spyOn(cc1, "wipe").mockImplementation((...values: Uint8Array[]) => {
      wiped.push(...values);
      wipe(...values);
    });
    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const transfer = await alice.vault.exportTeamKeys("team-1", receiver.request);
    // The export's signing secret keys (64 bytes) went through wipe.
    expect(wiped.filter((v) => v.length === 64).length).toBeGreaterThan(0);
    wiped.length = 0;
    const session = await receiver.openTeam(page, transfer);
    expect(wiped.filter((v) => v.length === 32).length).toBeGreaterThan(0);
    spy.mockRestore();
    expect(read(await (await session.openItem("item-1")).part(0, content.get("item-1", 0)))).toBe("kept working");
  });
});

describe("SP-02: opening a team downloads each record once, and checks as much (D-74)", () => {
  const mismatch = expect.objectContaining({ code: "TRUST_FAILURE", reason: "key_mismatch" });
  const own = { type: "member-keys", accountId: "dave" };

  /** dave joined and waits: no roster names his keys, so only the bundle check can refuse others. */
  async function waiting() {
    const { w } = await team("bob");
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1");
    const page = (store = new TamperingStore(w.server.as("dave"))) => ({ store, anchors: new MemoryLocalKeyStore(), clock: w.clock });
    return { w, dave, page };
  }

  it("a split open: three requests in the vault, two in the page, the chain always before the keys", async () => {
    const { alice, w } = await setup();
    (await alice.vault.openTeam("team-1")).close(); // the floor is at the tip
    const vault = meter(alice.store as never);
    const receiver = await createTeamKeyReceiver("alice", "team-1");
    const transfer = await alice.vault.exportTeamKeys("team-1", receiver.request);
    expect(vault.queries.map((q) => q.type)).toEqual(["member-keys-wrap", "team-key-version", "member-keys"]);
    expect(vault.calls).toBe(3);
    const store = new TamperingStore(w.server.as("alice"));
    const page = meter(store as never);
    expect((await receiver.openTeam({ store, anchors: new MemoryLocalKeyStore(), clock: w.clock }, transfer)).state).toBe("ready");
    // Keys listed first could miss some a newer version names: a false trust failure.
    expect(page.queries.map((q) => q.type)).toEqual(["team-key-version", "member-keys"]);
    expect(page.calls).toBe(2);
  });

  it("a waiting member shown other keys under their name: refused in the vault, the export and the page", async () => {
    const { w, dave, page } = await waiting();
    const receiver = await createTeamKeyReceiver("dave", "team-1");
    const transfer = await dave.vault.exportTeamKeys("team-1", receiver.request);
    const other = forgeMemberKeys("dave", 1, strangerKeys());
    const session = await receiver.openTeam(page(new TamperingStore(w.server.as("dave")).replace(own, other)), transfer);
    expect(session.failure).toEqual(mismatch);
    dave.store.replace(own, other);
    expect((await dave.vault.openTeam("team-1")).failure).toEqual(mismatch);
    const again = await createTeamKeyReceiver("dave", "team-1");
    const commits = dave.store.commits.length;
    await expect(dave.vault.exportTeamKeys("team-1", again.request)).rejects.toEqual(mismatch);
    expect(dave.store.commits.length).toBe(commits);
  });

  it("keys the list leaves out or repeats are asked for by their identity", async () => {
    const { w, dave, page } = await waiting();
    const open = async (store: TamperingStore) => {
      const receiver = await createTeamKeyReceiver("dave", "team-1");
      return receiver.openTeam(page(store), await dave.vault.exportTeamKeys("team-1", receiver.request));
    };
    const list = { type: "member-keys", teamId: "team-1" } as const;
    expect((await open(new TamperingStore(w.server.as("dave")).hideInList(list, { accountId: "dave" }))).state).toBe("pending");
    // Another record at the same version, listed first: neither is picked.
    const twice = new TamperingStore(w.server.as("dave"));
    const honest = twice.list.bind(twice);
    twice.list = async (query) => (query.type === "member-keys" ? [forgeMemberKeys("dave", 1, strangerKeys()), ...(await honest(query))] : honest(query));
    expect((await open(twice)).state).toBe("pending");
    // Withheld both ways: refused, as before.
    await expect(open(new TamperingStore(w.server.as("dave")).drop(own as never).hideInList(list, { accountId: "dave" }))).rejects.toEqual(expect.objectContaining({ code: "MALFORMED_RECORD" }));
  });

  it("a page whose store fails while opening keeps no key", async () => {
    const { dave, page, w } = await waiting();
    const receiver = await createTeamKeyReceiver("dave", "team-1");
    const transfer = await dave.vault.exportTeamKeys("team-1", receiver.request);
    const wiped: Uint8Array[] = [];
    const wipe = cc1.wipe.bind(cc1);
    const spy = vi.spyOn(cc1, "wipe").mockImplementation((...values: Uint8Array[]) => {
      wiped.push(...values);
      wipe(...values);
    });
    const store = new TamperingStore(w.server.as("dave")).failOn({ type: "member-keys", teamId: "team-1" });
    await expect(receiver.openTeam(page(store), transfer)).rejects.toEqual(expect.objectContaining({ code: "STORE_ERROR" }));
    spy.mockRestore();
    expect(wiped.some((v) => v.length === 64)).toBe(true);
  });
});
