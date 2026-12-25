// Inboxes (§7.4) and submissions to them (§7.5, §7.6).
import { fromBase64url } from "../encoding/base64url.js";
import { bytes } from "../encoding/canonical.js";
import { labelled } from "../encoding/labels.js";
import { decodeInboxLink, encodeInboxHash, encodeLinkKey } from "../encoding/link.js";
import { ConvoyError, malformed, trustFailure } from "../errors.js";
import { callPort, type RecordStore } from "../ports.js";
import { createInbox, inboxToJson, openInboxKey, parseInbox, type Inbox } from "../records/inbox.js";
import {
  encryptSubmissionPart,
  encryptSubmissionPartStream,
  openEnvelope,
  openSubmissionPart,
  openSubmissionPartStream,
  parseSubmission,
  sealSubmission,
  submissionToJson,
} from "../records/submission.js";
import type { WireRecord } from "../ports.js";
import { POST_QUANTUM_SUITE } from "../suites/registry.js";
import type { Suite } from "../suites/suite.js";
import type { ContentPorts } from "./context.js";
import { Draft } from "./draft.js";
import { OpenedSubmission, withKeyCopy } from "./opened.js";
import { commitContent } from "./store.js";
import { checkId } from "../encoding/json.js";

const inboxHash = (suite: Suite, publicKey: Uint8Array) => suite.hash(labelled(suite, "inbox-public-key", bytes(publicKey)));

/** An inbox link's value: the public key, or its hash in the post-quantum suite (§15.4). Only for a key this client made or recomputed. */
export function inboxLink({ suite, publicKey }: Pick<Inbox, "suite" | "publicKey">): string {
  return suite.kem ? encodeInboxHash(inboxHash(suite, publicKey)) : encodeLinkKey(publicKey);
}

/**
 * The key the link names, and its suite. A hash needs the key itself, which the integration serves
 * and the link decides (§15.4). Throws `MALFORMED_RECORD`, `UNSUPPORTED_VERSION`, `TRUST_FAILURE`
 * (`key_mismatch`).
 */
function linkedKey(ports: ContentPorts, linkKey: string, served: string | undefined): { suite: Suite; publicKey: Uint8Array } {
  const link = decodeInboxLink(linkKey);
  if ("publicKey" in link) return { suite: ports.suite, publicKey: link.publicKey };
  if (typeof served !== "string") throw malformed();
  const suite = POST_QUANTUM_SUITE;
  const publicKey = fromBase64url(served, suite.sizes.encryptionPublicKey);
  if (!suite.equal(inboxHash(suite, publicKey), link.publicKeyHash)) throw trustFailure("key_mismatch");
  return { suite, publicKey };
}

/** Creates and stores an inbox key record, in the suite of its team key version (§15.4); returns the value for the link's fragment (§7.4). */
export async function storeInbox(
  ports: ContentPorts,
  store: RecordStore,
  suite: Suite,
  input: { teamId: string; inboxId: string; teamKeyVersion: number; createdBy: string },
  teamKey: Uint8Array,
): Promise<{ linkKey: string }> {
  const record = createInbox(suite, { ...input, createdAt: ports.clock.now() }, teamKey);
  await commitContent(store, [{ op: "create", key: { type: "inbox", teamId: input.teamId, inboxId: input.inboxId }, record: inboxToJson(record) }]);
  return { linkKey: inboxLink(record) };
}

export async function fetchInbox(store: RecordStore, teamId: string, inboxId: string): Promise<Inbox> {
  // A caller's bad id is `MALFORMED_RECORD`, before the store is asked (§9, review 073 G).
  checkId(inboxId);
  const json = await callPort(() => store.get({ type: "inbox", teamId, inboxId }));
  if (json === null || json === undefined) throw new ConvoyError("STORE_ERROR");
  return parseInbox(json, { teamId, inboxId });
}

/** Seals with the id the integration chose; returns the `submission` record to store with the parts. */
export type SubmissionDraft = Draft<[submissionId: string], WireRecord>;

/**
 * Sender side (§7.5): seals to the public key **from the link**, never one a server
 * offers (SP-14, TH-21); `servedKey` only completes a link that carries its hash (§15.4). Throws
 * `MALFORMED_RECORD` for a bad or low-order key, `TRUST_FAILURE` (`key_mismatch`) for another one.
 */
export function newSubmissionDraft(ports: ContentPorts, linkKey: string, teamId: string, inboxId: string, servedKey?: string): SubmissionDraft {
  checkId(teamId);
  checkId(inboxId);
  const { suite, publicKey } = linkedKey(ports, linkKey, servedKey);
  if (suite.isLowOrder(publicKey)) throw malformed();
  return new Draft(
    suite,
    (key, index, content) => encryptSubmissionPart(suite, key, index, content),
    (key, index, source, done) => encryptSubmissionPartStream(suite, key, index, source, done),
    // Sealed here, never sent: a submission draft is never bound (§7.4).
    async (contentKey, manifest, _sent, submissionId) => {
      checkId(submissionId);
      return submissionToJson(sealSubmission(suite, { teamId, inboxId, submissionId }, publicKey, contentKey, ports.clock.now(), manifest));
    },
  );
}

/** Member side (§7.6): the envelope the integration gives, opened with the inbox key. */
export function openSubmissionRecord(
  ports: ContentPorts,
  inbox: Inbox,
  teamKey: Uint8Array,
  submissionId: string,
  json: unknown,
): OpenedSubmission {
  checkId(submissionId);
  const { teamId, inboxId } = inbox;
  const record = parseSubmission(json, { teamId, inboxId, submissionId });
  // An envelope is sealed to the inbox's key, so in its suite (§15.4).
  if (record.suite !== inbox.suite) throw trustFailure("context_mismatch");
  const inboxKey = openInboxKey(inbox, teamKey);
  try {
    const envelope = openEnvelope(record, inboxKey);
    return new OpenedSubmission(
      envelope.createdAt,
      envelope.manifest,
      ports.settings.maxBufferedSize,
      (entry) => {
        const contentKey = envelope.contentKey.slice();
        return {
          open: (ciphertext) => openSubmissionPart(record, { ...envelope, contentKey }, entry, ciphertext),
          release: () => ports.suite.wipe(contentKey),
        };
      },
      (entry, source) =>
        withKeyCopy((k) => ports.suite.wipe(k), envelope.contentKey, (contentKey) => openSubmissionPartStream(record, { ...envelope, contentKey }, entry, source)),
      () => ports.suite.wipe(envelope.contentKey),
    );
  } finally {
    ports.suite.wipe(inboxKey.secretKey);
  }
}
