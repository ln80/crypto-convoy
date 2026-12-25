// What a client outside the team can do (§7.3, §7.5): no account and no store.
import { checkId } from "../encoding/json.js";
import { decodeLinkKey, decodeShareSecret } from "../encoding/link.js";
import { resolveSettings, systemClock, type Clock, type Settings } from "../ports.js";
import { parseItem } from "../records/item.js";
import { openShareKey, parseShare } from "../records/share.js";
import { CURRENT_SUITE, ready } from "../suites/registry.js";
import { newSubmissionDraft, type SubmissionDraft } from "./inbox.js";
import { openedItem } from "./items.js";
import type { OpenedItem } from "./opened.js";

export interface LinkClientOptions {
  readonly clock?: Clock;
  /** Only `maxBufferedSize` matters here. */
  readonly settings?: Settings;
}

export interface LinkClient {
  /**
   * Opens an item from one of its shares: the link's secret (`takeLinkKey({ kind: "share" })`), and
   * the `share` and `item` records, which the integration serves while the share is active (§7.3,
   * D-71). Parts are then opened on demand. Call it from the page for shares, never by looking at
   * the link's prefix. Throws `MALFORMED_RECORD`, `UNSUPPORTED_VERSION`, `TRUST_FAILURE`
   * (`context_mismatch`), `DECRYPTION_FAILED`.
   */
  openShare(linkKey: string, teamId: string, itemId: string, shareId: string, shareRecord: unknown, itemRecord: unknown): OpenedItem;
  /**
   * For links made with `shareLinkKey`, which carry the item's own key.
   * Opens a shared item from its link key and its `item` record, which the integration serves by
   * the route it chooses (§7.3). Parts are then opened on demand. Throws `MALFORMED_RECORD`,
   * `UNSUPPORTED_VERSION`, `TRUST_FAILURE` (`context_mismatch`), `DECRYPTION_FAILED`.
   */
  openSharedItem(linkKey: string, teamId: string, itemId: string, itemRecord: unknown): OpenedItem;
  /**
   * Starts a submission sealed to the inbox key from the link (§7.5, SP-14). A link of a
   * post-quantum inbox (it starts with `3`) carries the key's hash: pass `publicKey`, the `inbox`
   * record's, which the integration serves to the page (§15.4). Ignored for any other link. Throws
   * `MALFORMED_RECORD`, `UNSUPPORTED_VERSION`, `TRUST_FAILURE` (`key_mismatch`: not the link's key).
   */
  beginSubmission(linkKey: string, teamId: string, inboxId: string, publicKey?: string): SubmissionDraft;
}

/** A client with no account. Loads libsodium. */
export async function createLinkClient(options: LinkClientOptions = {}): Promise<LinkClient> {
  await ready();
  const ports = { suite: CURRENT_SUITE, clock: options.clock ?? systemClock, settings: resolveSettings(options.settings) };
  return {
    openShare: (linkKey, teamId, itemId, shareId, shareRecord, itemRecord) => {
      checkId(teamId);
      checkId(itemId);
      checkId(shareId);
      const share = parseShare(shareRecord, { teamId, itemId, shareId });
      const item = parseItem(itemRecord, { teamId, itemId });
      const secret = decodeShareSecret(linkKey);
      try {
        return openedItem(ports, item, openShareKey(share, secret, item));
      } finally {
        ports.suite.wipe(secret);
      }
    },
    openSharedItem: (linkKey, teamId, itemId, itemRecord) => {
      // A caller's bad id is `MALFORMED_RECORD`, never a context mismatch (§9, review 073 G).
      checkId(teamId);
      checkId(itemId);
      const record = parseItem(itemRecord, { teamId, itemId });
      return openedItem(ports, record, decodeLinkKey(linkKey));
    },
    beginSubmission: (linkKey, teamId, inboxId, publicKey) => newSubmissionDraft(ports, linkKey, teamId, inboxId, publicKey),
  };
}
