// Item drafts and opened items (§7.1–§7.3), independent of where content is stored.
import { encryptItemPart, encryptItemPartStream, openManifest, openPart, openPartStream, type Item } from "../records/item.js";
import type { ManifestEntry } from "../records/manifest.js";
import type { ContentPorts } from "./context.js";
import { Draft } from "./draft.js";
import { OpenedItem, withKeyCopy } from "./opened.js";

/** Seals with the item's id. */
export type ItemDraft = Draft<[itemId: string], void>;

export function newItemDraft(
  ports: ContentPorts,
  seal: (itemKey: Uint8Array, manifest: readonly ManifestEntry[], sent: () => void, itemId: string) => Promise<void>,
): ItemDraft {
  const { suite } = ports;
  return new Draft(
    suite,
    (key, index, content) => encryptItemPart(suite, key, index, content),
    (key, index, source, done) => encryptItemPartStream(suite, key, index, source, done),
    seal,
  );
}

/** Takes ownership of `itemKey`: closing the opened item wipes it. */
export function openedItem(ports: ContentPorts, record: Item, itemKey: Uint8Array): OpenedItem {
  let manifest;
  try {
    manifest = openManifest(record, itemKey);
  } catch (error) {
    // It owns the key: a manifest that doesn't open wipes it (review 049 I).
    ports.suite.wipe(itemKey);
    throw error;
  }
  return new OpenedItem(
    manifest,
    ports.settings.maxBufferedSize,
    (entry) => {
      const key = itemKey.slice();
      return { open: (ciphertext) => openPart(record, key, entry, ciphertext), release: () => ports.suite.wipe(key) };
    },
    (entry, source) => withKeyCopy((k) => ports.suite.wipe(k), itemKey, (key) => openPartStream(record, key, entry, source)),
    () => ports.suite.wipe(itemKey),
  );
}
