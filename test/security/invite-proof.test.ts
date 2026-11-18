/**
 * SP-24: An invite proof shows a joiner's keys came from an owner's invite link.
 * Threats: TH-04, TH-37, TH-43.
 */
import { describe, expect, it } from "vitest";
import { decodeInvite, encodeInvite } from "../../src/encoding/link.js";
import { isConvoyError } from "../../src/errors.js";
import { createMemberKeys, memberKeysToJson, signTicket } from "../../src/records/member-keys.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import type { TeamSession } from "../../src/team/session.js";
import { bundleOf, forgeFirstVersion, forgeMemberKeys, strangerKeys } from "../support/forge.js";
import { requestOf, team } from "../support/teams.js";

const trust = (reason: string) => expect.objectContaining({ code: "TRUST_FAILURE", reason });
const memberKeysKey = (accountId: string, memberKeysVersion = 1, teamId = "team-1") => ({ type: "member-keys", teamId, accountId, memberKeysVersion }) as const;

type Pairs = ReturnType<typeof strangerKeys>;

/** A member keys record for `keys`, proven with the invite's seed: what whoever holds the link can publish. */
function provenRecord(invite: string, accountId: string, keys: Pairs, options: { memberKeysVersion?: number; teamId?: string } = {}) {
  const { seed, ticketSignature } = decodeInvite(invite);
  const pair = cc1.signingKeyPair(seed);
  return memberKeysToJson(
    createMemberKeys(
      cc1,
      {
        teamId: options.teamId ?? "team-1",
        accountId,
        memberKeysVersion: options.memberKeysVersion ?? 1,
        signingPublicKey: keys.signing.publicKey,
        encryptionPublicKey: keys.encryption.publicKey,
        recoveryPublicKey: cc1.signingKeyPair(cc1.randomBytes(32)).publicKey,
        createdAt: 1,
      },
      keys.signing.secretKey,
      { invite: { publicKey: pair.publicKey, secretKey: pair.secretKey, ticketSignature } },
    ),
  );
}

/** An invite whose ticket `signerSecretKey` signed, with the anchor of the session's current version. */
async function inviteSignedBy(session: TeamSession, signerSecretKey: Uint8Array): Promise<string> {
  const { anchor } = decodeInvite(await session.owner().createInvite());
  const seed = cc1.generateSigningSeed();
  const ticketSignature = signTicket(cc1, signerSecretKey, session.teamId, cc1.signingKeyPair(seed).publicKey);
  return encodeInvite({ anchor, seed, ticketSignature });
}

describe("SP-24: an invite proves a joiner's keys (D-68)", () => {
  it("a join with an owner's invite reads as proven, with its issuer, and is approved by the owner", async () => {
    const { w, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    const request = await requestOf(aliceTeam.owner(), "dave");
    expect(request).toMatchObject({ status: "awaiting-approval", proof: "invite", inviteIssuer: "alice" });
    await aliceTeam.owner().approve([request.keys!]);
    expect((await dave.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("keys the server publishes under the joiner's account, or shows the owner instead of the joiner's, read unproven (TH-04)", async () => {
    const { w, members, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    // The server shows the owner its own keys under dave's account.
    members.alice!.store.replace(memberKeysKey("dave"), forgeMemberKeys("dave", 1, strangerKeys()));
    expect(await requestOf(aliceTeam.owner(), "dave")).toMatchObject({ proof: "none" });
    expect((await requestOf(aliceTeam.owner(), "dave")).inviteIssuer).toBeUndefined();
    // Keys published for an account that never joined.
    await w.server.as("erin").commit([{ op: "create", key: memberKeysKey("erin"), record: forgeMemberKeys("erin", 1, strangerKeys()) }]);
    expect(await requestOf(aliceTeam.owner(), "erin")).toMatchObject({ status: "awaiting-approval", proof: "none" });
  });

  it("a proof copied onto other keys, another account or another team proves nothing", async () => {
    const { w, members, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    const real = (await members.alice!.store.get(memberKeysKey("dave"))) as { invite: unknown };
    const other = forgeMemberKeys("dave", 1, strangerKeys());
    // Other keys under dave's account, with dave's invite field.
    members.alice!.store.replace(memberKeysKey("dave"), { ...other, invite: real.invite });
    expect(await requestOf(aliceTeam.owner(), "dave")).toMatchObject({ proof: "none" });
    members.alice!.store.reset();
    // Another account, with dave's field.
    await w.server.as("erin").commit([{ op: "create", key: memberKeysKey("erin"), record: { ...forgeMemberKeys("erin", 1, strangerKeys()), invite: real.invite } }]);
    expect(await requestOf(aliceTeam.owner(), "erin")).toMatchObject({ proof: "none" });
    // Another team: alice owns team-2 too, and a team-1 invite proves nothing there.
    await members.alice!.vault.createTeam("team-2");
    const team2 = await members.alice!.vault.openTeam("team-2");
    await w.server.as("frank").commit([{ op: "create", key: memberKeysKey("frank", 1, "team-2"), record: provenRecord((await aliceTeam.owner().createInvite()), "frank", strangerKeys(), { teamId: "team-2" }) }]);
    expect(await requestOf(team2.owner(), "frank")).toMatchObject({ status: "awaiting-approval", proof: "none" });
  });

  it("a ticket by a member who isn't an owner is refused at join, with nothing written, and proves nothing in a record", async () => {
    const { w, members, aliceTeam } = await team("bob");
    const bob = await bundleOf(members.bob!.vault);
    const invite = await inviteSignedBy(aliceTeam, bob.pairs.signing.secretKey);
    const dave = await w.account("dave");
    await expect(dave.vault.joinTeam("team-1", { invite })).rejects.toEqual(trust("bad_signature"));
    expect(await members.alice!.store.get(memberKeysKey("dave"))).toBeNull();
    await w.server.as("erin").commit([{ op: "create", key: memberKeysKey("erin"), record: provenRecord(invite, "erin", strangerKeys()) }]);
    expect(await requestOf(aliceTeam.owner(), "erin")).toMatchObject({ proof: "none" });
  });

  it("an invite by an owner who was removed from the owner list stops proving, and is refused at join", async () => {
    const { w, members, aliceTeam } = await team("bob");
    await aliceTeam.owner().setOwners(["alice", "bob"]);
    const bobTeam = await members.bob!.vault.openTeam("team-1");
    const invite = await bobTeam.owner().createInvite();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite });
    const alice = await members.alice!.vault.openTeam("team-1");
    expect(await requestOf(alice.owner(), "dave")).toMatchObject({ proof: "invite", inviteIssuer: "bob" });
    await alice.owner().setOwners(["alice"]);
    expect(await requestOf(alice.owner(), "dave")).toMatchObject({ proof: "none" });
    const erin = await w.account("erin");
    await expect(erin.vault.joinTeam("team-1", { invite })).rejects.toEqual(trust("bad_signature"));
    expect(await members.alice!.store.get(memberKeysKey("erin"))).toBeNull();
  });

  it("an invite stops proving once its owner re-keys", async () => {
    const { w, members, aliceTeam } = await team();
    const invite = await aliceTeam.owner().createInvite();
    const alice = members.alice!;
    await alice.vault.rekey("team-1", { phrase: alice.recoveryPhrase });
    // The owner's own reconcile approves its re-key and replaces its signing key in the owner list (D-47).
    await (await alice.vault.openTeam("team-1")).owner().reconcile(["alice"]);
    const dave = await w.account("dave");
    await expect(dave.vault.joinTeam("team-1", { invite })).rejects.toEqual(trust("bad_signature"));
  });

  it("the invite's anchor is a root: a forged team served at the join is refused, with nothing written (TH-04)", async () => {
    const { w, members, aliceTeam } = await team();
    const invite = await aliceTeam.owner().createInvite();
    const mallory = await w.account("mallory");
    await mallory.vault.joinTeam("team-1");
    const m = await bundleOf(mallory.vault);
    const owner = { accountId: "mallory", keys: m.pairs, published: m.published };
    const dave = await w.account("dave");
    dave.store.rollback("team-1", 1).fork("team-1", 1, forgeFirstVersion({ owner, roster: [owner] }));
    // Refused by the anchor, before the ticket is checked against the forged team's owners.
    await expect(dave.vault.joinTeam("team-1", { invite })).rejects.toEqual(trust("chain_conflict"));
    expect(await members.alice!.store.get(memberKeysKey("dave"))).toBeNull();
  });

  it("a proof the server strips leaves a valid record that reads unproven", async () => {
    const { w, members, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    const { invite: _stripped, ...record } = (await members.alice!.store.get(memberKeysKey("dave"))) as Record<string, unknown>;
    members.alice!.store.replace(memberKeysKey("dave"), record);
    const request = await requestOf(aliceTeam.owner(), "dave");
    expect(request).toMatchObject({ status: "awaiting-approval", proof: "none" });
    // Still the joiner's keys: approving them works.
    await aliceTeam.owner().approve([request.keys!]);
    expect((await dave.vault.openTeam("team-1")).state).toBe("ready");
  });

  it("a re-key carrying an invite isn't proven by it: an invite proves only a first join", async () => {
    const { members, aliceTeam } = await team("bob");
    await members.bob!.store.commit([{ op: "create", key: memberKeysKey("bob", 2), record: provenRecord((await aliceTeam.owner().createInvite()), "bob", strangerKeys(), { memberKeysVersion: 2 }) }]);
    expect(await requestOf(aliceTeam.owner(), "bob")).toMatchObject({ status: "rekey-awaiting-approval", proof: "none" });
  });

  it("an invite bound to the invitee's account proves that account alone; another holder of the link can't use it (review 052 B)", async () => {
    const { w, members, aliceTeam } = await team();
    const invite = await aliceTeam.owner().createInvite({ accountId: "dave" });
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite });
    expect(await requestOf(aliceTeam.owner(), "dave")).toMatchObject({ proof: "invite", inviteIssuer: "alice", inviteBound: true });
    // Another account with the same link: refused at join, and a record it publishes proves nothing.
    const erin = await w.account("erin");
    await expect(erin.vault.joinTeam("team-1", { invite })).rejects.toEqual(trust("bad_signature"));
    await w.server.as("frank").commit([{ op: "create", key: memberKeysKey("frank"), record: provenRecord(invite, "frank", strangerKeys()) }]);
    expect(await requestOf(aliceTeam.owner(), "frank")).toMatchObject({ proof: "none" });
    expect(await members.alice!.store.get(memberKeysKey("erin"))).toBeNull();
  });

  it("an unbound invite reads as such", async () => {
    const { w, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    expect(await requestOf(aliceTeam.owner(), "dave")).toMatchObject({ proof: "invite", inviteBound: false });
  });

  it("Limit (TH-43): whoever holds the link makes a proven join; one link proving two accounts is reported", async () => {
    const { w, aliceTeam } = await team();
    const invite = await aliceTeam.owner().createInvite();
    const dave = await w.account("dave");
    const erin = await w.account("erin");
    await dave.vault.joinTeam("team-1", { invite });
    await erin.vault.joinTeam("team-1", { invite });
    const overview = await aliceTeam.owner().overview(["dave", "erin"]);
    expect(overview.accounts.filter((a) => a.proof === "invite").map((a) => a.accountId)).toEqual(["dave", "erin"]);
    expect(overview.warnings).toContainEqual({ code: "invite-shared", accountIds: ["dave", "erin"], action: "approve" });
  });

  it("reconcile never approves a proven join (SP-22, D-31)", async () => {
    const { w, aliceTeam } = await team();
    const dave = await w.account("dave");
    await dave.vault.joinTeam("team-1", { invite: (await aliceTeam.owner().createInvite()) });
    const report = await aliceTeam.owner().reconcile(["alice", "dave"]);
    expect(report.rotatedTo).toBeUndefined();
    expect(report.needsHuman).toContainEqual(expect.objectContaining({ accountId: "dave", reason: "awaiting-approval", proof: "invite" }));
    expect((await dave.vault.openTeam("team-1")).state).toBe("pending");
  });

  it("an invite is checked before anything is fetched or written: a malformed value is refused", async () => {
    const { w, members, aliceTeam } = await team();
    const dave = await w.account("dave");
    const invite = await aliceTeam.owner().createInvite();
    await expect(dave.vault.joinTeam("team-1", { invite: invite.slice(0, -4) })).rejects.toSatisfy((e) => isConvoyError(e, "MALFORMED_RECORD"));
    await expect(dave.vault.joinTeam("team-1", { invite: "2" + invite.slice(1) })).rejects.toSatisfy((e) => isConvoyError(e, "UNSUPPORTED_VERSION"));
    await expect(dave.vault.joinTeam("team-1", { invite: (await aliceTeam.inviteAnchor()) })).rejects.toSatisfy((e) => isConvoyError(e, "MALFORMED_RECORD"));
    expect(await members.alice!.store.get(memberKeysKey("dave"))).toBeNull();
  });
});
