// Counts what a device fetches from the key store: records by type and version, bytes, calls (plan 043).
import type { RecordStore } from "../../src/ports.js";

export interface Meter {
  bytesIn: number;
  bytesOut: number;
  calls: number;
  /** The `team-key-version` versions each listing returned, in order. */
  chainVersions: number[][];
  queries: { type: string; fromVersion?: number; toVersion?: number; accountId?: string }[];
  reset(): void;
}

/** Wraps `store.inner` (a `TamperingStore`'s honest store) so every call is counted. */
export function meter(store: { inner: RecordStore }): Meter {
  const inner = store.inner;
  const list = inner.list.bind(inner);
  const get = inner.get.bind(inner);
  const commit = inner.commit.bind(inner);
  const m: Meter = {
    bytesIn: 0,
    bytesOut: 0,
    calls: 0,
    chainVersions: [],
    queries: [],
    reset() {
      m.bytesIn = 0;
      m.bytesOut = 0;
      m.calls = 0;
      m.chainVersions = [];
      m.queries = [];
    },
  };
  inner.list = async (query) => {
    const result = await list(query);
    m.calls++;
    m.bytesIn += JSON.stringify(result).length;
    m.queries.push(query as Meter["queries"][number]);
    if (query.type === "team-key-version") m.chainVersions.push(result.map((r) => (r as { version: number }).version));
    return result;
  };
  inner.get = async (key) => {
    const result = await get(key);
    m.calls++;
    m.bytesIn += result === null || result === undefined ? 0 : JSON.stringify(result).length;
    return result;
  };
  inner.commit = async (ops) => {
    m.calls++;
    m.bytesOut += JSON.stringify(ops).length;
    return commit(ops);
  };
  return m;
}
