// One parse call per record type, with the context the samples were made for.
import { parseAccountKeyWrap } from "../../src/records/account-key-wrap.js";
import { parseInbox } from "../../src/records/inbox.js";
import { parseItem } from "../../src/records/item.js";
import { parseMemberKem } from "../../src/records/member-kem.js";
import { parseMemberKeys } from "../../src/records/member-keys.js";
import { parseMemberKeysWrap } from "../../src/records/member-keys-wrap.js";
import { parseShare } from "../../src/records/share.js";
import { parseSubmission } from "../../src/records/submission.js";
import { parseTeamKeyVersion } from "../../src/records/team-key-version.js";
import type { sampleRecords, SampleType } from "./records.js";

export function parsers({ submissionId, records }: ReturnType<typeof sampleRecords>): Record<SampleType, (json: unknown) => unknown> {
  const keys = parseMemberKeys(records["member-keys"], { teamId: "team-1", accountId: "alice" });
  return {
    "account-key-wrap": (j) => parseAccountKeyWrap(j, { accountId: "alice", accountKeyVersion: 1, method: "recovery" }),
    "member-keys": (j) => parseMemberKeys(j, { teamId: "team-1", accountId: "alice" }),
    "member-kem": (j) => parseMemberKem(j, keys),
    "member-keys-wrap": (j) => parseMemberKeysWrap(j, { accountId: "alice", teamId: "team-1", accountKeyVersion: 1 }),
    "team-key-version": (j) => parseTeamKeyVersion(j, { teamId: "team-1" }),
    item: (j) => parseItem(j, { teamId: "team-1", itemId: "item-1" }),
    share: (j) => parseShare(j, { teamId: "team-1", itemId: "item-1", shareId: "share-1" }),
    inbox: (j) => parseInbox(j, { teamId: "team-1", inboxId: "inbox-1" }),
    submission: (j) => parseSubmission(j, { teamId: "team-1", inboxId: "inbox-1", submissionId }),
  };
}
