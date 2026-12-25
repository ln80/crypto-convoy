// Valid records of every type, built with the library, for round-trip, downgrade and fuzz tests.
import { accountKeyWrapToJson, createAccountKeyWrap } from "../../src/records/account-key-wrap.js";
import { createInbox, inboxToJson } from "../../src/records/inbox.js";
import { createItem, itemToJson, openItemKey } from "../../src/records/item.js";
import { createMemberKeys, keysHash, memberKeysToJson } from "../../src/records/member-keys.js";
import { bundleKeyPairs, createMemberKeysWrap, generateBundle, memberKeysWrapToJson } from "../../src/records/member-keys-wrap.js";
import { createShare, shareSecret, shareToJson } from "../../src/records/share.js";
import { createSubmission, submissionToJson } from "../../src/records/submission.js";
import { createTeamKeyVersion, teamKeyVersionToJson } from "../../src/records/team-key-version.js";
import { createMemberKem, deriveKemKeyPair, memberKemToJson } from "../../src/records/member-kem.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import type { Suite } from "../../src/suites/suite.js";

/** `teamSuite`: the suite of the records a switched team writes in the post-quantum one (§15.1). */
export function sampleRecords(teamSuite: Suite = cc1) {
  const suite = cc1;
  const accountKey = suite.randomBytes(32);
  const teamKey = suite.randomBytes(32);
  const bundle = { ...generateBundle(suite), floor: { version: 1, hash: new Uint8Array(32).fill(5) } };
  const pairs = bundleKeyPairs(suite, bundle);
  const signer = { accountId: "alice", signingPublicKey: pairs.signing.publicKey };
  const recovery = suite.signingKeyPair(suite.randomBytes(32));
  const memberKeys = createMemberKeys(
    suite,
    {
      teamId: "team-1", accountId: "alice", memberKeysVersion: 1, signingPublicKey: pairs.signing.publicKey,
      encryptionPublicKey: pairs.encryption.publicKey, recoveryPublicKey: recovery.publicKey, createdAt: 1,
    },
    pairs.signing.secretKey,
    { recoverySigningSecretKey: recovery.secretKey },
  );
  const hash = keysHash(memberKeys);
  const sealTo = teamSuite.kem ? deriveKemKeyPair(teamSuite, memberKeys, pairs.signing.secretKey) : pairs.encryption;
  const version = createTeamKeyVersion(teamSuite, {
    teamId: "team-1", version: 1, prevHash: new Uint8Array(32), owners: [signer], createdAt: 1,
    roster: [{ accountId: "alice", memberKeysVersion: 1, keysHash: hash, encryptionPublicKey: sealTo.publicKey }],
    signer, signerSecretKey: pairs.signing.secretKey, teamKey,
  });
  const item = createItem(suite, { teamId: "team-1", itemId: "item-1", teamKeyVersion: 1, createdBy: "alice", createdAt: 1 }, teamKey, [
    { content: new TextEncoder().encode("hi"), meta: new Uint8Array([1]) },
  ]);
  const shareIds = { teamId: "team-1", itemId: "item-1", shareId: "share-1" };
  const share = createShare(suite, shareIds, shareSecret(suite, teamKey, shareIds), openItemKey(item.record, teamKey), item.record);
  const inbox = createInbox(teamSuite, { teamId: "team-1", inboxId: "inbox-1", teamKeyVersion: 1, createdBy: "alice", createdAt: 1 }, teamKey);
  const submission = createSubmission(teamSuite, { teamId: "team-1", inboxId: "inbox-1", submissionId: "submission-1" }, inbox.publicKey, 1, [
    { content: new TextEncoder().encode("hello") },
  ]);
  return {
    secrets: { accountKey, teamKey, bundle, pairs, sealTo, methodKey: accountKey.slice().reverse() },
    records: {
      "account-key-wrap": accountKeyWrapToJson(
        createAccountKeyWrap(suite, { accountId: "alice", accountKeyVersion: 1, method: "recovery" }, accountKey.slice().reverse(), accountKey, recovery.publicKey),
      ),
      "member-keys": memberKeysToJson(memberKeys),
      "member-kem": memberKemToJson(createMemberKem(cc1Xwing, memberKeys, pairs.signing.secretKey)),
      "member-keys-wrap": memberKeysWrapToJson(
        createMemberKeysWrap(suite, { accountId: "alice", teamId: "team-1", memberKeysVersion: 1, accountKeyVersion: 1 }, accountKey, bundle),
      ),
      "team-key-version": teamKeyVersionToJson(version),
      item: itemToJson(item.record),
      share: shareToJson(share),
      inbox: inboxToJson(inbox),
      submission: submissionToJson(submission.record),
    },
    parts: { item: item.parts, submission: submission.parts },
    submissionId: submission.record.submissionId,
  };
}

export type SampleType = keyof ReturnType<typeof sampleRecords>["records"];
