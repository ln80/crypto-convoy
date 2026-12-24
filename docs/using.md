# Using the library

> Status: draft. Follows protocol v1.

## Role

Answers: **how does an application call the library?**

## Audience

Integrators writing the client: the account vault, team sessions, content, and administration.

## What the library does

The library manages keys and does the cryptography. Your app stores the content: parts and submissions go wherever your pipeline puts them (D-25).

Three entry points:

| Import | For |
| --- | --- |
| `@ln80/crypto-convoy` | The account vault, team sessions, transfers between contexts, the link client, errors and the interface types |
| `@ln80/crypto-convoy/browser` | `createIndexedDbLocalKeyStore()` and `takeLinkKey()` |
| `@ln80/crypto-convoy/testing` | An honest in-memory key store, a fake OPRF server, a memory key store and a clock, for your tests |

### Quick start

```ts
import { createVault } from "@ln80/crypto-convoy";
import { FakeOprfServer, MemoryLocalKeyStore, MemoryRecordStore } from "@ln80/crypto-convoy/testing";

const keyStore = new MemoryRecordStore();   // in production: your RecordStore over your key store API
const local = new MemoryLocalKeyStore();    // in a browser: createIndexedDbLocalKeyStore()
const oprf = new FakeOprfServer();         // in production: your OprfService client
const settings = { oprf: await oprf.clientSettings() }; // in production: OPRF public keys shipped in your client code (D-53)
const vault = await createVault({ store: keyStore.as("alice"), oprf, deviceKeys: local, anchors: local, settings }, "alice");

await vault.setup("1234");
const { recoveryPhrase } = vault.beginRecoverySetup(); // show it, then ask the user to type it back
await vault.confirmRecoveryPhrase(typedBack, { currentPin: pin }); // teams need recovery set up (D-35); the PIN confirms it (D-61)
await vault.createTeam("team-1");
const team = await vault.openTeam("team-1");
```

`test/compatibility/scenario.test.ts` walks through every operation with the public API only, shaped like a product's pipelines.

### Creating content: a draft, sealed last

The order fits a create → upload → finalize pipeline. The id can come from your server after the first part is encrypted.

```ts
const draft = team.beginItem();
const value = draft.addPart(text, { meta: format });         // ciphertext: send it with your "create" call
const id = await yourApi.create(value);                      // your server assigns the id
for (const file of files) {
  const ref = draft.partRef(bytes);                          // a keyed reference, safe to send (never a plain hash)
  await yourApi.upload(id, draft.addPartStream(file.stream(), { meta: name })); // ciphertext chunks
}
await draft.seal(id);                                        // writes the item's key record; then finalize
```

Inbox submissions from outside work the same way: `(await createLinkClient()).beginSubmission(linkKey, teamId, inboxId)`, then `addPart`, then `seal(submissionId)`. It returns the submission record, which you store with its parts.

### Reading: open, then parts on demand

```ts
const opened = await team.openItem(id);                      // parts' meta and sizes
const value = await opened.part(0, () => yourApi.download(id, 0));
for await (const chunk of opened.partStream(1, () => yourApi.downloadStream(id, 1))) { /* … */ }
```

`part` is buffered: all of it or an error. A part above `settings.maxBufferedSize` (default 64 MiB) is refused before your fetcher is called. `partStream` yields authenticated chunks and ends with an error if the content is incomplete; discard what you received in that case. A read still waiting for its fetcher when you `close()` the item fails with `DECRYPTION_FAILED`: don't report that one as tampering (review 063 C). A `partStream` you started reading before `close()` keeps its own key and finishes (review 069 B). A source you pass to `addPartStream` must hand over a new buffer for each chunk: one it reuses changes what is encrypted (review 065 D).

A link holder opens an item with `linkClient.openShare`, from the link's secret and the two records you serve ([below](#share-and-inbox-links)).

### Reading with no server: an export the user keeps

When you hand users their key records and encrypted content to read offline, serve the records from a `RecordStore` over the export and unlock with the phrase alone (D-70). The vault may try a write while opening a team (moving the floor): a store that refuses it is fine, the open goes on.

```ts
const local = new MemoryLocalKeyStore();                     // fresh: a device with no stored state
const vault = await createVault({ store: exportStore, oprf: noOprf, deviceKeys: local, anchors: local }, accountId);
await vault.unlockWithPhrase(phrase);                        // no device, no PIN, no record written
const team = await vault.openTeam(teamId);
const opened = await team.openSubmission(inboxId, submissionId, record);
```

Export every `team-key-version` from 1 and every `member-keys` record of the team: verifying the chain checks each roster entry against its published keys (§4.5). Tell your users what D-70's Consequence lists: an older copy reads as older with no report, a submission can be replaced by whoever holds the inbox's public key so the sender and date are your metadata, and the copy opens with the phrase of its time. Online, keep `recover`: it registers the device and sets a PIN.

### Key custody: one context or two

The **vault** holds the account key and does only what needs it: setup, unlock, devices, credentials, account rotation, and creating, joining, re-keying and leaving teams. A **team session** holds one team's keys and does everything else.

If both run in one context, `vault.openTeam(teamId)`. If the vault runs elsewhere (for example an iframe on its own origin), the page asks for one team's keys and the vault seals them to it:

```ts
// page
const receiver = await createTeamKeyReceiver(accountId, teamId);
// …send receiver.request to the vault over your channel; the vault calls exportTeamKeys(teamId, request)…
const team = await receiver.openTeam({ store, anchors }, transfer);
// the invite link's invite went to joinTeam(teamId, { invite }): the transfer carries the floor set there, moved forward by the vault (§5.8, D-54)
```

The transfer opens only for that receiver, once. Your bridge carries the two strings and decides which page may ask for which team; the library never sees your domain layout (D-29).

### Status, warnings and administration

What to render:

- `vault.status()`: `account` (`not-set-up`, `locked`, `unlocked`), `deviceRegistered`, this device's `deviceId` (or `null`), `recovery` and `pin` (`not-set-up`, `set-up`). A PIN or recovery wrap that can't be read reads as `set-up`, and `warnings()` names it. This device's wrap that can't be read reads as `deviceRegistered: false`: offer the PIN or the phrase, which registers the device again.
- `vault.listDevices()`: `{ deviceId, current }` per device wrap that parses; `current` marks this device's id, and `status().deviceRegistered` says whether its wrap still opens. Keep names and dates on your server, keyed by `deviceId` (integration guide, Devices).
- `vault.warnings()`: `recovery-not-set-up`, `pin-not-set-up`, `rekey-needed` for teams whose keys predate the current phrase, answered with `rekey(teamId, { phrase })`, which takes the typed phrase's key, never the stored one (D-56), and `foreign-member-keys` for teams where keys were published under the account that this vault didn't make, or whose keys fail their checks, which a server withholding the account's published keys causes too (D-43, D-58): treat it as a likely sign of session theft, and answer it with `secureAccount`, not `rekey` (D-54); a team `secureAccount` still reports failed, with a wrap planted with the account key, needs support (TH-20). `pin-upgrade-failed`: the PIN still works under its old key; with `action: "report"`, your OPRF service answered with a key your client doesn't pin (TH-51): investigate your server. `recovery-key-mismatch`: the phrase the user typed opens the account but the recovery wrap names another key, so someone with the account key rewrote it (D-56): answer it with `secureAccount`. `recovery-not-set-up` comes with the other warnings, never instead of them: on an account that had recovery, a session deleted the wrap (TH-46); answer the other warnings first.
- `team.ownerChanges` and `team.memberChanges`: owner list and roster changes since this account last verified the team, each with its signer (SP-15).
- `team.state`: `not-joined`, `pending`, `ready` or `unverified`.
- `team.owner().overview(activeIds)`, for owners: each account's `status` (`no-keys`, `awaiting-approval`, `approved`, `outdated`, `rekey-awaiting-approval`), its newest `keys` (a handle to approve), their `proof` (`recovery`, `invite` with the owner who made the link, or `none`), and warnings (`single-owner`, `members-awaiting-approval`, `rekeys-awaiting-approval`, `rotation-needed`, `invite-shared`) with the operation that clears each.

`team.owner()` throws `NOT_AN_OWNER` for anyone else, so member screens can't reach admin operations. Every call takes and returns plain data.

#### Admin recipes

**At every owner session**, run the autopilot with the accounts your product considers members:

```ts
const report = await team.owner().reconcile(activeIds);
// report.removed, approvedRekeys: done. report.needsHuman: show these, with their reason.
```

It rotates out holders no longer active (never owners), approves re-keys proven by the member's recovery phrase, and approves your own re-key when this session holds the keys and you gave the phrase (D-47); without the phrase, approve your own keys by hand after checking the handle (review 063 A). It never widens access otherwise, never changes owners, and leaves `awaiting-approval`, `outdated`, `rekey-unproven`, `owner-rekey` and `inactive-owner` to a human (SP-22). `{ dryRun: true }` returns the plan for a preview.

| Situation | Calls |
| --- | --- |
| **New user** | `vault.setup(pin)`, `beginRecoverySetup()`, `confirmRecoveryPhrase(typedBack, { currentPin: pin })` |
| **Invite someone** | On the owner's client, put `owner.createInvite()` in the invite link's fragment, and let the owner share the link; the joiner calls `vault.joinTeam(teamId, { invite })`, which refuses a chain without its anchor; every later open, in any context, starts from the floor it sets (D-48, D-50). When the link reaches them outside your server, redirects included, the joiner can't be shown a forged team and the overview shows the join's proof as `invite` (TH-04, SP-24, D-68); otherwise compare the anchor code before approving (integration guide) |
| **Approve someone** | Check the request out of band, unless the overview shows it proven (`invite` for a join, `recovery` for a re-key of a member who isn't an owner: an owner's re-key always needs the check, D-47), then `owner.approve([account.keys])` with the handles from `overview` (they carry the reviewed keys' hash, D-55): one rotation for all of them, joiners and re-keys alike. It refuses (`STALE_VERSION`) if newer keys appeared since the review, and with `TRUST_FAILURE` if the server serves other keys than those reviewed |
| **Set up a team with many members** | Invite everyone, let them join, then approve every `awaiting-approval` account from `overview` in one `owner.approve(...)` call: one version instead of one per member (integration guide) |
| **Name devices** | After a registration, send your server `status().deviceId` with a label; show `listDevices()` joined with those labels, `current` marking this device |
| **Someone leaves** | Drop them from `activeIds`; the next `reconcile` rotates. Or `owner.remove([accountId])` now. Then replace the team's inboxes if they must not read new submissions (TH-30) |
| **Device lost, never used by anyone** | `vault.revokeDevice(deviceId)` from another device |
| **Device possibly misused, or PIN leaked** | End the account's other sign-in sessions, `beginRecoverySetup()`, then `vault.secureAccount({ phrase, newPhrase: typedBack, newPin })` from a clean device, with a new phrase and a PIN different from the old one (both recommended: the retired version still opens with the old ones, SP-19): new account key, other devices cut, every team re-keyed with a recovery proof that owners' `reconcile` approves. Pass `teamIds` (your product's teams for the user) so a team whose keys were deleted is reported too (D-60). Retry any `failed` team, before your next `reconcile` as an owner, with `vault.rekey(teamId, { phrase: newPhrase, oldPhrase: phrase })` (with no new phrase, `{ phrase }`); one whose floor didn't check out also needs `anchor`, from an owner, outside your server (it replaces every root, TH-04) with an anchor an owner sends you out of band (`team.inviteAnchor()`, D-54). Then reset the account on your other devices |
| **Recovery phrase leaked, or after a support restore** | End the account's other sign-in sessions, `beginRecoverySetup()`, then `vault.secureAccount({ phrase, newPhrase: typedBack, newPin? })`: new account key and phrase, other devices cut, every team re-keyed with a proof by the old phrase (D-45). Retry a `failed` team with `vault.rekey(teamId, { phrase: newPhrase, oldPhrase: phrase })`, still proven (D-49, D-56); one whose floor didn't check out also needs an anchor from an owner (D-54) |
| **Replace the recovery phrase** | `beginRecoverySetup()`, then `confirmRecoveryPhrase(typedBack, { currentPhrase })`: teams re-key with proof. With `{ currentPin }` instead (phrase lost), each team needs an owner's approval (D-41) |
| **Change the PIN** | `vault.changePin(newPin, { currentPin })`, or `{ phrase }` when the PIN is forgotten or not set |
| **Hand over or add an owner** | `owner.setOwners([...])`: a rotation with the new owner list; keeps every holder |
| **Single owner warning** | Add a co-owner with `setOwners`: a team whose only owner loses every credential is frozen (TH-18) |

Every access change is a rotation (D-37), so the team key version moves often. `draft.seal` and `createInbox` retry once by themselves when it moved; `STALE_VERSION` after that means the id is taken or writes keep racing; a seal that reached the store binds the draft to its id, whatever came back: after a failure, seal it again under the same id (`STALE_VERSION` then may mean that seal was stored: open the item), or `discard()` it and start a new draft for another id (review 076 A). After a rotation that failed, writes are `STALE_VERSION` until the session reaches the version it tried: retry the rotation, or reload (review 076 B). After `session.close()`, calls already running complete or fail with `DECRYPTION_FAILED`, never under a wiped key, and every later call throws: open the team again (review 067 B, 069 C). `vault.lock()`, or another unlock, while a vault call runs lets that call finish with the key it took; a rotation finishing after a lock leaves the vault locked (review 069 A), and so does an unlock or `setup()` still running when you lock: it throws instead, and an account `setup()` created stays, unlocked by its PIN (review 071 E, 072 B). A call that finds its key wiped throws a plain `Error` rather than writing under it: a library bug, so report it (plan 040). The same error comes from a zero key someone who holds the enclosing key supplied: an owner's roster, a forged transfer, or a member keys wrap made with the account key (review 072 C). A local device key of zeros is no registration: the PIN or the phrase registers the device again (D-58). `rotate` and `secureAccount` throw `STALE_VERSION` when the PIN or the phrase changed on another device while they ran, or another device's unlock upgraded the PIN wrap: retry, and a replaced phrase is then `WRONG_CREDENTIAL`. When the store fails while a rotation switches, the library checks whether it was stored, and goes on if so. If `secureAccount` throws anyway, lock, unlock again and run it again: a second run rotates once more and re-keys every team (review 076 C). After `STORE_ERROR` from `changePin` or `confirmRecoveryPhrase`, try the new credential first: it may be in place. An unlock that a rotation overtook is `STALE_VERSION`: unlock again. If `warnings()` reports `recovery-key-mismatch` and `secureAccount` with the real phrase is `WRONG_CREDENTIAL`, the recovery wrap was garbled: set up recovery again with the PIN (`beginRecoverySetup`, then `confirmRecoveryPhrase(phrase, { currentPin })`), or ask support. `session.close()` forgets the team keys; the member keys stay in memory until the session is dropped (best effort, D-21). Close a team's sessions and receivers after `leaveTeam`: they keep working until closed. Keep a team session open rather than reopening it: its first owner overview, or its first old item, reads the team's history once, and later calls reuse it (scope.md, size limits). A rotation now fails on a duplicate `member-keys` record of any account, which only a server tampering can produce, as the overview already does. When `status().deviceRegistered` turns `false` in an open vault, the account was rotated on another device: its warnings read the retired version, so lock and unlock again (review 069 C). On a `ready` session, `NOT_GRANTED` for an item or an inbox means its record names a version above the current one, which the server altered: report it, don't wait for an approval (review 067 C).

### Errors

Every operation throws one class, `ConvoyError`, with a `code` from protocol §9 (and a `reason` for `TRUST_FAILURE`). Branch with `isConvoyError(error, "WRONG_CREDENTIAL")`.

| Code | What to do |
| --- | --- |
| `WRONG_CREDENTIAL` | Ask again |
| `PIN_RATE_LIMITED` | Wait, or offer the recovery phrase; never retry automatically |
| `DEVICE_NOT_REGISTERED` | Unlock with the PIN (this registers the device) |
| `NOT_GRANTED` | Wait for an owner, or show the content as unavailable |
| `STALE_VERSION` | Reopen the team and try again; for an approval, review the newer keys first |
| `LAST_OWNER` | Step down first: an owner calls `setOwners` without this account (another owner, if the team doesn't open); the only owner can't leave (D-65) |
| `NOT_AN_OWNER` | Hide owner screens for this account |
| `RECOVERY_NOT_SET_UP` | Run the recovery setup (`beginRecoverySetup`, `confirmRecoveryPhrase`) |
| `TRUST_FAILURE` | Stop and show a security warning. A team session becomes `unverified` for good (`session.failure`). On a PIN operation, your OPRF service answered with an evaluation its pinned key didn't prove (D-53) |
| `MALFORMED_RECORD`, `UNSUPPORTED_VERSION`, `DECRYPTION_FAILED` | Tampered or unsupported data: report, don't retry. `UNSUPPORTED_VERSION` on a PIN operation: a key id your `settings.oprf` doesn't pin; ship its public key |
| `STORE_ERROR` | Your `RecordStore` or `OprfService` failed (`error.cause`); retry, except PIN evaluations |

Your `RecordStore` signals a refused write with `StoreConflictError`, and your `OprfService` a spent PIN budget with `RateLimitedError`.

### Share and inbox links

Put `shareItem().linkKey` and `createInbox().linkKey` values in the URL **fragment**. To show an inbox's link again later, call `inboxLinkKey(inboxId)`: it checks the stored record, so your server can't choose the key (D-67). On the page that opens them, call `takeLinkKey()` first (`takeLinkKey({ kind: "share" })` for a share): it reads the fragment and removes it from the address bar and the current history entry (the browser's history may still keep the full address). Keep the value it returns in memory: a second call finds no fragment and returns `null`. For a page that must survive a reload, `takeLinkKey({ keep: true })` leaves a valid key in the address: the page's scripts can read it, the screen shows it, and a copied address carries it (D-22). Follow the share-link checklist in [scope.md](scope.md#what-the-integration-does).

**Several links per item (D-71).** Each link has its own secret, so you can list an item's links and revoke one while the others keep working. The page that opens them needs 1.2.0 or later: update it before anything creates one.

```ts
const { linkKey, shareRecord } = await team.shareItem(itemId, shareId); // store shareRecord; call again to show the same link

// On the share's page:
const secret = takeLinkKey({ kind: "share" });
const opened = linkClient.openShare(secret, teamId, itemId, shareId, shareRecord, itemRecord);
```

`shareLinkKey(itemId)` stays available, deprecated for new links: it returns the item's own key, the same in every link. Links already sent keep opening: `takeLinkKey()`, then `linkClient.openSharedItem(linkKey, teamId, itemId, itemRecord)`. Deploy pages that call `openShare` before anything calls `shareItem`: an older page refuses the new links. Your duties are in the [integration guide](integration.md#share-links).

### Integrating a server

[integration.md](integration.md) covers the key store, the OPRF server and where your content pipeline plugs in.
