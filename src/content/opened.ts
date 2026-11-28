// Opened items and submissions (§7.2, §7.3, §7.6): the manifest, then parts on demand.
import { decryptionFailed, malformed } from "../errors.js";
import { concat } from "../internal/bytes.js";
import type { ManifestEntry } from "../records/manifest.js";
import type { PartInfo, PartSource } from "./context.js";

/**
 * Takes its own copy of the key, synchronously, for one buffered part: `close()` during the fetch
 * then never leaves it decrypting under the wiped key (review 073 A). `release` wipes the copy.
 */
type OpenPart = (entry: ManifestEntry) => { open(ciphertext: Uint8Array): Uint8Array; release(): void };
type OpenPartStream = (entry: ManifestEntry, source: AsyncIterable<Uint8Array>) => AsyncGenerator<Uint8Array, void, undefined>;

/** Holds the content key; `close()` forgets it. */
class Opened {
  /** Each part's index, `meta` and ciphertext size. */
  readonly parts: readonly PartInfo[];
  readonly #manifest: readonly ManifestEntry[];
  readonly #maxBufferedSize: number;
  readonly #open: OpenPart;
  readonly #openStream: OpenPartStream;
  readonly #wipe: () => void;
  #closed = false;

  /** @internal */
  constructor(
    manifest: readonly ManifestEntry[],
    maxBufferedSize: number,
    open: OpenPart,
    openStream: OpenPartStream,
    wipe: () => void,
  ) {
    this.#manifest = manifest;
    this.#maxBufferedSize = maxBufferedSize;
    this.#open = open;
    this.#openStream = openStream;
    this.#wipe = wipe;
    this.parts = manifest.map((e) => ({ index: e.index, meta: e.meta.slice(), size: e.ciphertextSize }));
  }

  /**
   * One part, buffered: the full plaintext or an error (SP-18). A part above `maxBufferedSize`
   * is refused with `MALFORMED_RECORD` before a fetcher is called (§3.4). Throws `DECRYPTION_FAILED`.
   */
  async part(index: number, source: PartSource): Promise<Uint8Array> {
    const entry = this.#entry(index);
    if (entry.ciphertextSize > this.#maxBufferedSize) throw malformed();
    // Before the first await: a read started before `close()` completes, as a stream does.
    const opener = this.#open(entry);
    try {
      const resolved = typeof source === "function" ? await source() : source;
      if (resolved instanceof Uint8Array) return opener.open(resolved);
      const chunks: Uint8Array[] = [];
      let size = 0;
      for await (const chunk of resolved) {
        size += chunk.length;
        if (size > entry.ciphertextSize) throw decryptionFailed();
        chunks.push(chunk);
      }
      return opener.open(concat(...chunks));
    } finally {
      opener.release();
    }
  }

  /**
   * One part, streamed: authenticated chunks; ends with `DECRYPTION_FAILED` if incomplete. The stream
   * takes its own copy of the key before waiting for the source: closing then never leaves it under a
   * wiped key, which the server could encrypt chosen chunks for (review 069 B).
   */
  async *partStream(index: number, source: PartSource): AsyncGenerator<Uint8Array, void, undefined> {
    const entry = this.#entry(index);
    const iterable = (async function* () {
      const resolved = typeof source === "function" ? await source() : source;
      if (resolved instanceof Uint8Array) yield resolved;
      else yield* resolved;
    })();
    yield* this.#openStream(entry, iterable);
  }

  /** Forgets the content key. */
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#wipe();
  }

  #entry(index: number): ManifestEntry {
    if (this.#closed) throw new Error("crypto-convoy: closed");
    const entry = this.#manifest[index];
    if (!entry) throw malformed();
    return entry;
  }
}

/** An opened submission: its parts, and the sender's informative time (TH-35). */
export class OpenedSubmission extends Opened {
  readonly createdAt: number;

  /** @internal */
  constructor(createdAt: number, ...args: ConstructorParameters<typeof Opened>) {
    super(...args);
    this.createdAt = createdAt;
  }
}

export { Opened as OpenedItem };

/** Runs a stream with its own copy of `key`, taken now and wiped when the stream ends (review 069 B). */
export function withKeyCopy<T>(wipe: (key: Uint8Array) => void, key: Uint8Array, run: (copy: Uint8Array) => AsyncGenerator<T, void, undefined>): AsyncGenerator<T, void, undefined> {
  const copy = key.slice();
  return (async function* () {
    try {
      yield* run(copy);
    } finally {
      wipe(copy);
    }
  })();
}
