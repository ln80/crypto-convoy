// Runs the built package as a consumer would: no test setup, no source files.
// `npm run test:package` after `npm run build`.
import { createLinkClient, createTeamKeyReceiver, createVault } from "@ln80/crypto-convoy";
import { FakeOprfServer, MemoryLocalKeyStore, MemoryRecordStore } from "@ln80/crypto-convoy/testing";
import { takeLinkKey } from "@ln80/crypto-convoy/browser";
import { readFileSync } from "node:fs";

const server = new MemoryRecordStore();
const keys = new MemoryLocalKeyStore();
const oprf = new FakeOprfServer();
const settings = { argon2: { write: { opslimit: 2, memlimit: 64 * 1024 * 1024 } }, oprf: await oprf.clientSettings() };
const vault = await createVault({ store: server.as("a"), oprf, deviceKeys: keys, anchors: keys, settings }, "a");
await vault.setup("1234");
await vault.confirmRecoveryPhrase(vault.beginRecoverySetup().recoveryPhrase, { currentPin: "1234" });
await vault.createTeam("t");
const team = await vault.openTeam("t");
const draft = team.beginItem();
const ciphertext = draft.addPart(new TextEncoder().encode("ok"));
await draft.seal("i");

const client = await createLinkClient();
const shared = client.openSharedItem(await team.shareLinkKey("i"), "t", "i", await server.anonymous().get({ type: "item", teamId: "t", itemId: "i" }));
const link = await team.shareItem("i", "s");
const fromLink = client.openShare(link.linkKey, "t", "i", "s", link.shareRecord, await server.anonymous().get({ type: "item", teamId: "t", itemId: "i" }));
if (new TextDecoder().decode(await fromLink.part(0, ciphertext)) !== "ok") throw new Error("package smoke test failed: shareItem");
const receiver = await createTeamKeyReceiver("a", "t");
const page = await receiver.openTeam({ store: server.as("a"), anchors: new MemoryLocalKeyStore() }, await vault.exportTeamKeys("t", receiver.request));
const fromPage = await (await page.openItem("i")).part(0, ciphertext);
if (new TextDecoder().decode(await shared.part(0, ciphertext)) !== "ok" || new TextDecoder().decode(fromPage) !== "ok" || typeof takeLinkKey !== "function") {
  throw new Error("package smoke test failed");
}
// A share of the frozen vectors, opened by the built package (D-71).
const v = JSON.parse(readFileSync(new URL("../vectors/share.v1.json", import.meta.url), "utf8"));
const secret = takeLinkKey({ kind: "share", location: { hash: `#${v.linkKey}`, href: `https://app.example/s#${v.linkKey}` }, history: { state: null, replaceState() {} } });
const fromShare = await client.openShare(secret, v.teamId, v.itemId, v.shareId, v.record, v.itemRecord).part(0, new Uint8Array(Buffer.from(v.part.ciphertext, "hex")));
if (Buffer.from(fromShare).toString("hex") !== v.part.plaintext) throw new Error("package smoke test failed: share");
console.log("package smoke test passed");
