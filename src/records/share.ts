// share (§4.12, D-71): an item key wrapped under a secret that only this share's link carries.
import { assertLive } from "../blocks/live.js";
import { unwrap, wrap, wrappedHash, type Wrapped } from "../blocks/wrap.js";
import { bytes, string, type Field } from "../encoding/canonical.js";
import type { JsonRecord } from "../encoding/json.js";
import { labelled } from "../encoding/labels.js";
import { decryptionFailed } from "../errors.js";
import type { Suite } from "../suites/suite.js";
import { expectContext, readRecord, readWrapped, writeHeader, writeWrapped, type RecordHeader } from "./common.js";
import type { Item } from "./item.js";

const SHARE = "share";
const KEY = 32;

export interface ShareContext {
  readonly teamId: string;
  readonly itemId: string;
  readonly shareId: string;
}

export interface Share extends RecordHeader, ShareContext {
  readonly wrappedItemKey: Wrapped;
}

const shareContext = (c: ShareContext): Field[] => [string(c.teamId), string(c.itemId), string(c.shareId)];

type SharedItem = Pick<Item, "suite" | "wrappedManifest">;

/**
 * Binds the item's manifest: every link gives its holder the item key, so without it one of them,
 * with whoever serves the records, could show another link's holder forged content (review 092 B).
 */
const wrapContext = (c: ShareContext, item: SharedItem): Field[] => [...shareContext(c), bytes(wrappedHash(item.suite, item.wrappedManifest))];

/** `teamKey` is the version the item's record names. A wiped one would give a secret anyone can compute. */
export function shareSecret(suite: Suite, teamKey: Uint8Array, context: ShareContext): Uint8Array {
  assertLive(suite, teamKey);
  return suite.keyedHash(teamKey, labelled("share-secret", ...shareContext(context)));
}

/** Not reachable from the public API yet: readers ship first (§10, plan 048). */
export function createShare(suite: Suite, context: ShareContext, secret: Uint8Array, itemKey: Uint8Array, item: SharedItem): Share {
  assertLive(suite, itemKey);
  return { v: 1, suite, ...context, wrappedItemKey: wrap(suite, secret, "share-item-key", wrapContext(context, item), itemKey) };
}

export function parseShare(json: unknown, expected: ShareContext): Share {
  const { header, fields } = readRecord(json, SHARE, ["teamId", "itemId", "shareId", "wrappedItemKey"]);
  const { suite } = header;
  const record: Share = {
    ...header,
    teamId: fields.id("teamId"),
    itemId: fields.id("itemId"),
    shareId: fields.id("shareId"),
    wrappedItemKey: readWrapped(fields, "wrappedItemKey", suite, KEY + suite.sizes.tag),
  };
  expectContext({ ...expected }, { ...record });
  return record;
}

/** §7.3: the item key from the link's secret, for the `item` record received with the share. Throws `DECRYPTION_FAILED`. */
export function openShareKey(record: Share, secret: Uint8Array, item: SharedItem): Uint8Array {
  const itemKey = unwrap(record.suite, secret, "share-item-key", wrapContext(record, item), record.wrappedItemKey);
  if (itemKey.length !== KEY) {
    record.suite.wipe(itemKey);
    throw decryptionFailed();
  }
  return itemKey;
}

export function shareToJson(record: Share): JsonRecord {
  return {
    ...writeHeader(SHARE, record.suite),
    teamId: record.teamId,
    itemId: record.itemId,
    shareId: record.shareId,
    wrappedItemKey: writeWrapped(record.wrappedItemKey),
  };
}
