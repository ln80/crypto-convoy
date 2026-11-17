// A malicious server for adversarial tests: an honest store view with tamper hooks
// (testing guide: swap, replay, rollback, drop, fork, garbage, withhold).
import type { RecordKey, RecordQuery, RecordStore, WriteOp } from "../../src/ports.js";

type Match = { type: string } & Record<string, unknown>;
const matches = (key: object, match: Record<string, unknown>) =>
  Object.entries(match).every(([field, value]) => (key as Record<string, unknown>)[field] === value);
const recordMatches = (record: unknown, match: Record<string, unknown>) =>
  typeof record === "object" && record !== null && matches(record, match);

export class TamperingStore implements RecordStore {
  #replacements: { match: Match; value: () => unknown }[] = [];
  #dropped: Match[] = [];
  #failing: Match[] = [];
  #chainCuts = new Map<string, number>();
  #forks: { teamId: string; version: number; record: unknown }[] = [];
  #listSwaps: { query: Match; match: Record<string, unknown>; value: () => unknown }[] = [];
  #listExtras: { query: Match; value: () => unknown }[] = [];
  #listHidden: { query: Match; match: Record<string, unknown> }[] = [];
  #commitFilter: ((ops: readonly WriteOp[]) => void) | undefined;
  #accountVersion: number | null | undefined;
  readonly commits: WriteOp[][] = [];

  /** The honest store behind the hooks; replaceable to simulate other faults. */
  constructor(public inner: RecordStore) {}

  /** Serves `value` for every record matching `match` (swap, replay, garbage). */
  replace(match: Match, value: unknown): this {
    this.#replacements.push({ match, value: () => structuredClone(value) });
    return this;
  }

  /** Withholds matching records: `get` returns null and `list` leaves them out. */
  drop(match: Match): this {
    this.#dropped.push(match);
    return this;
  }

  /** Fails reads of matching records, as a network error would (`get`, and `list` queries that match). */
  failOn(match: Match): this {
    this.#failing.push(match);
    return this;
  }

  /** Serves the team key chain only up to `version` (rollback). */
  rollback(teamId: string, version: number): this {
    this.#chainCuts.set(teamId, version);
    return this;
  }

  /** Serves `value` for records matching `match`, only in lists whose query matches `query` (a different answer per query). */
  replaceInList(query: Match, match: Record<string, unknown>, value: unknown): this {
    this.#listSwaps.push({ query, match, value: () => structuredClone(value) });
    return this;
  }

  /** Adds `value` to every list whose query matches `query` (a second record for one identity). */
  addToList(query: Match, value: unknown): this {
    this.#listExtras.push({ query, value: () => structuredClone(value) });
    return this;
  }

  /** Leaves records matching `match` out of lists whose query matches `query`; `get` still serves them. */
  hideInList(query: Match, match: Record<string, unknown>): this {
    this.#listHidden.push({ query, match });
    return this;
  }

  /** Serves another record for one version of the chain (fork). */
  fork(teamId: string, version: number, record: unknown): this {
    this.#forks.push({ teamId, version, record });
    return this;
  }

  /** Serves this account key version instead of the current one. */
  accountVersion(version: number | null): this {
    this.#accountVersion = version;
    return this;
  }

  /** Runs before each commit reaches the honest store; may throw to refuse or interrupt it. */
  onCommit(filter: (ops: readonly WriteOp[]) => void): this {
    this.#commitFilter = filter;
    return this;
  }

  reset(): this {
    this.#replacements = [];
    this.#dropped = [];
    this.#failing = [];
    this.#chainCuts.clear();
    this.#forks = [];
    this.#listSwaps = [];
    this.#listExtras = [];
    this.#listHidden = [];
    this.#commitFilter = undefined;
    this.#accountVersion = undefined;
    return this;
  }

  #tamper(record: unknown, key: object): unknown {
    if (this.#dropped.some((m) => matches(key, m) || recordMatches(record, m))) return null;
    const replacement = this.#replacements.find((r) => matches(key, r.match));
    if (replacement) return replacement.value();
    if ((key as RecordKey).type === "team-key-version") {
      const { teamId, version } = key as { teamId: string; version: number };
      const fork = this.#forks.find((f) => f.teamId === teamId && f.version === version);
      if (fork) return structuredClone(fork.record);
      const cut = this.#chainCuts.get(teamId);
      if (cut !== undefined && version > cut) return null;
    }
    return record;
  }

  async get(key: RecordKey) {
    if (this.#failing.some((m) => matches(key, m))) throw new Error("network");
    return this.#tamper(await this.inner.get(key), key);
  }

  async list(query: RecordQuery) {
    if (this.#failing.some((m) => matches(query, m))) throw new Error("network");
    const records = await this.inner.list(query);
    const out = records
      .map((record) => this.#tamper(record, { ...(record as object), type: query.type }))
      .map((record) => this.#listSwaps.find((s) => matches(query, s.query) && recordMatches(record, s.match))?.value() ?? record)
      .filter((record) => record !== null && !this.#listHidden.some((h) => matches(query, h.query) && recordMatches(record, h.match)));
    for (const extra of this.#listExtras) if (matches(query, extra.query)) out.push(extra.value() as object);
    if (query.type === "team-key-version") {
      for (const fork of this.#forks) {
        const present = out.some((r) => (r as { version: number }).version === fork.version);
        if (fork.teamId === query.teamId && fork.version >= query.fromVersion && !present) out.push(structuredClone(fork.record) as object);
      }
      out.sort((a, b) => (a as { version: number }).version - (b as { version: number }).version);
    }
    return out;
  }

  async getAccountKeyVersion(accountId: string) {
    return this.#accountVersion !== undefined ? this.#accountVersion : this.inner.getAccountKeyVersion(accountId);
  }

  async commit(ops: readonly WriteOp[]) {
    this.#commitFilter?.(ops);
    await this.inner.commit(ops);
    this.commits.push([...ops]);
  }
}

/** Keeps every record sent to the key store, for SP-01. */
export class RecordingStore implements RecordStore {
  readonly sentText: string[] = [];

  constructor(readonly inner: RecordStore) {}

  get = (key: RecordKey) => this.inner.get(key);
  list = (query: RecordQuery) => this.inner.list(query);
  getAccountKeyVersion = (accountId: string) => this.inner.getAccountKeyVersion(accountId);

  async commit(ops: readonly WriteOp[]) {
    for (const op of ops) this.sentText.push(JSON.stringify(op));
    await this.inner.commit(ops);
  }
}
