/**
 * SP-14: Only the team can open inbox submissions.
 * Threats: TH-21, TH-22, TH-30, TH-50.
 */
import { describe, expect, it } from "vitest";
import { encodeLinkKey } from "../../src/encoding/link.js";
import { createInbox, inboxToJson } from "../../src/records/inbox.js";
import { sessionInternals, type TeamSession } from "../../src/team/session.js";
import { openEnvelope, parseSubmission } from "../../src/records/submission.js";
import { suiteFor } from "../../src/suites/registry.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { ContentStore, addParts, read } from "../support/content-store.js";
import { outsider, servedKey } from "../support/link-client.js";
import { team } from "../support/teams.js";

/** An outside sender's submission: parts uploaded, then sealed with the id the integration chose. */
async function send(team: TeamSession, linkKey: string, content: ContentStore, submissionId: string, values: string[], inboxId = "inbox-1") {
  const draft = (await outsider()).beginSubmission(linkKey, "team-1", inboxId, await servedKey(team, inboxId));
  addParts(draft, content, submissionId, values);
  const record = await draft.seal(submissionId);
  content.putRecord(submissionId, record);
  return record;
}

describe("SP-14: only the team opens inbox submissions", () => {
  it("a member opens what an outside sender submitted, part by part", async () => {
    const { aliceTeam, members } = await team("bob");
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    await send(aliceTeam, linkKey, content, "sub-1", ["hello", "file"]);
    const opened = await (await members.bob!.vault.openTeam("team-1")).openSubmission("inbox-1", "sub-1", content.record("sub-1"));
    expect(opened.parts).toHaveLength(2);
    expect(read(await opened.part(1, content.get("sub-1", 1)))).toBe("file");
  });

  it("a sender can't open another sender's submission", async () => {
    const { aliceTeam } = await team();
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const record = parseSubmission(await send(aliceTeam, linkKey, content, "sub-1", ["secret"]), { teamId: "team-1", inboxId: "inbox-1", submissionId: "sub-1" });
    // What a sender holds: the public key from the link, and any key pair of their own.
    expect(() => openEnvelope(record, record.suite.generateEncryptionKeyPair())).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("refuses an envelope under another id or for another inbox", async () => {
    const { aliceTeam } = await team();
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    await aliceTeam.createInbox("inbox-2");
    await send(aliceTeam, linkKey, content, "sub-1", ["x"]);
    await expect(aliceTeam.openSubmission("inbox-1", "sub-2", { ...(content.record("sub-1") as object), submissionId: "sub-2" })).rejects.toEqual(
      expect.objectContaining({ code: "DECRYPTION_FAILED" }),
    );
    await expect(aliceTeam.openSubmission("inbox-2", "sub-1", { ...(content.record("sub-1") as object), inboxId: "inbox-2" })).rejects.toEqual(
      expect.objectContaining({ code: "DECRYPTION_FAILED" }),
    );
  });

  it("another team's inbox key can't open the submission", async () => {
    const { aliceTeam, members } = await team();
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    await send(aliceTeam, linkKey, content, "sub-1", ["x"]);
    const alice = members.alice!;
    await alice.vault.createTeam("team-2");
    await (await alice.vault.openTeam("team-2")).createInbox("inbox-1");
    const other = await alice.store.get({ type: "inbox", teamId: "team-2", inboxId: "inbox-1" });
    alice.store.replace({ type: "inbox", teamId: "team-1", inboxId: "inbox-1" }, { ...(other as object), teamId: "team-1" });
    const session = await alice.vault.openTeam("team-1");
    await expect(session.openSubmission("inbox-1", "sub-1", content.record("sub-1"))).rejects.toEqual(
      expect.objectContaining({ code: "DECRYPTION_FAILED" }),
    );
  });

  it("the sender seals to the key in the link: no server is consulted (TH-21)", async () => {
    const { aliceTeam } = await team();
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const record = parseSubmission(await send(aliceTeam, linkKey, content, "sub-1", ["to the team"]), { teamId: "team-1", inboxId: "inbox-1", submissionId: "sub-1" });
    expect(() => openEnvelope(record, record.suite.generateEncryptionKeyPair())).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
    expect((await aliceTeam.openSubmission("inbox-1", "sub-1", content.record("sub-1"))).parts).toHaveLength(1);
  });

  it("refuses a low-order inbox key in a link", async () => {
    await expect((async () => (await outsider()).beginSubmission(encodeLinkKey(new Uint8Array(32)), "team-1", "inbox-1"))()).rejects.toEqual(
      expect.objectContaining({ code: "MALFORMED_RECORD" }),
    );
  });

  it("Limit: a member removed after the inbox was created can still open new submissions (TH-30)", async () => {
    const { aliceTeam, members } = await team("bob");
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const bobSession = await members.bob!.vault.openTeam("team-1");
    await aliceTeam.owner().rotate({ keep: [] });
    await send(aliceTeam, linkKey, content, "sub-1", ["later"]);
    const opened = await bobSession.openSubmission("inbox-1", "sub-1", content.record("sub-1"));
    expect(read(await opened.part(0, content.get("sub-1", 0)))).toBe("later");

    // Replacing the inbox ends it: the new key pair is under a version bob never received.
    const { linkKey: replaced } = await aliceTeam.replaceInbox("inbox-1", "inbox-2");
    await send(aliceTeam, replaced, content, "sub-2", ["new"], "inbox-2");
    await expect(bobSession.openSubmission("inbox-2", "sub-2", content.record("sub-2"))).rejects.toEqual(
      expect.objectContaining({ code: "NOT_GRANTED" }),
    );
  });
});

describe("SP-14: showing an inbox's link again (D-67)", () => {
  const inboxKey = { type: "inbox" as const, teamId: "team-1", inboxId: "inbox-1" };

  it("gives the link key the inbox was created with, from any member's session", async () => {
    const { aliceTeam, members } = await team("bob");
    const content = new ContentStore();
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    const bobTeam = await members.bob!.vault.openTeam("team-1");
    const again = await bobTeam.inboxLinkKey("inbox-1");
    expect(again).toBe(linkKey);
    await send(aliceTeam, again, content, "sub-1", ["sent through the shown link"]);
    const opened = await aliceTeam.openSubmission("inbox-1", "sub-1", content.record("sub-1"));
    expect(read(await opened.part(0, content.get("sub-1", 0)))).toBe("sent through the shown link");
  });

  it("refuses a record whose public key the server changed: no key is returned", async () => {
    const { aliceTeam, members } = await team();
    await aliceTeam.createInbox("inbox-1");
    const stored = (await members.alice!.store.get(inboxKey)) as Record<string, unknown>;
    const serverKey = suiteFor(stored["suite"] as string).generateEncryptionKeyPair().publicKey;
    members.alice!.store.replace(inboxKey, { ...stored, publicKey: Buffer.from(serverKey).toString("base64url") });
    await expect((await members.alice!.vault.openTeam("team-1")).inboxLinkKey("inbox-1")).rejects.toEqual(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("refuses another inbox's record served under this id", async () => {
    const { aliceTeam, members } = await team();
    await aliceTeam.createInbox("inbox-1");
    await aliceTeam.createInbox("inbox-2");
    const other = await members.alice!.store.get({ ...inboxKey, inboxId: "inbox-2" });
    members.alice!.store.replace(inboxKey, other);
    await expect((await members.alice!.vault.openTeam("team-1")).inboxLinkKey("inbox-1")).rejects.toEqual(
      expect.objectContaining({ code: "TRUST_FAILURE", reason: "context_mismatch" }),
    );
  });

  it("refuses an inbox that doesn't exist, and one at a version the session doesn't hold", async () => {
    const { aliceTeam, members } = await team("bob");
    await expect(aliceTeam.inboxLinkKey("missing")).rejects.toEqual(expect.objectContaining({ code: "STORE_ERROR" }));
    const { linkKey } = await aliceTeam.createInbox("inbox-1");
    await aliceTeam.owner().remove(["bob"]);
    await aliceTeam.createInbox("inbox-2");
    const bob = await members.bob!.vault.openTeam("team-1");
    // Limit (TH-30): an inbox at a version bob held stays his to read, so its link too.
    expect(await bob.inboxLinkKey("inbox-1")).toBe(linkKey);
    await expect(bob.inboxLinkKey("inbox-2")).rejects.toEqual(expect.objectContaining({ code: "NOT_GRANTED" }));
  });

  it("Limit (TH-50): a removed member's record at a version he held, served by the server, gives a link to his key, for an inbox made after his removal too", async () => {
    const { members, aliceTeam } = await team("bob", "carol");
    const held = await sessionInternals(await members.bob!.vault.openTeam("team-1")).teamKey(2);
    await aliceTeam.owner().remove(["bob"]);
    // Replacing an inbox ends a removed member's access (D-20), but not for a link rebuilt from a
    // record he forged: only the server's write-once and current-version rules keep it out (§11).
    await aliceTeam.createInbox("inbox-1");
    const forged = createInbox(cc1, { teamId: "team-1", inboxId: "inbox-1", teamKeyVersion: 2, createdBy: "alice", createdAt: 1 }, held);
    members.carol!.store.replace(inboxKey, inboxToJson(forged));
    const carol = await members.carol!.vault.openTeam("team-1");
    expect(await carol.inboxLinkKey("inbox-1")).toBe(encodeLinkKey(forged.publicKey));
  });
});
