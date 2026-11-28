/**
 * Opt-in benchmark (`npm run bench`): what a device fetches from the key store per operation, for a few
 * team sizes (plan 043, review 079). It asserts the shapes the v1 limits rely on (scope.md, size limits)
 * and writes the figures to the OS temp directory.
 */
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ContentStore } from "../support/content-store.js";
import { meter, type Meter } from "../support/meter.js";
import { team } from "../support/teams.js";

const GRID: [members: number, versions: number][] = [
  [10, 50],
  [10, 200],
  [30, 100],
];

async function measure(m: Meter, run: () => Promise<unknown>) {
  m.reset();
  const t = performance.now();
  await run();
  return { ms: Math.round(performance.now() - t), kib: Math.round(m.bytesIn / 1024), calls: m.calls };
}

describe("bench: the chain history's cost (plan 043)", () => {
  const rows: Record<string, unknown>[] = [];

  it.each(GRID)("%i members × %i versions", async (members, versions) => {
    const names = Array.from({ length: members - 1 }, (_, i) => `m${String(i).padStart(3, "0")}`);
    const { aliceTeam, members: accounts } = await team(...names);
    const content = new ContentStore();
    const first = aliceTeam.beginItem();
    content.put("item-0", 0, first.addPart(new TextEncoder().encode("history")));
    await first.seal("item-0");
    for (let v = aliceTeam.currentVersion; v < versions; v++) await aliceTeam.owner().rotate({ keep: names });
    const alice = accounts.alice!;
    const m = meter(alice.store as never);
    const chainKib = Math.round(JSON.stringify(await alice.store.inner.list({ type: "team-key-version", teamId: "team-1", fromVersion: 1 })).length / 1024);

    const row: Record<string, unknown> = { members, versions, chainKib };
    (await alice.vault.openTeam("team-1")).close();
    const s = await alice.vault.openTeam("team-1");
    row.openAtFloor = await measure(m, async () => (await alice.vault.openTeam("team-1")).close());
    row.overviewFirst = await measure(m, () => s.owner().overview(names));
    row.rotate = await measure(m, () => s.owner().rotate({ keep: names }));
    row.overviewAfterRotate = await measure(m, () => s.owner().overview(names));
    row.reconcile = await measure(m, () => s.owner().reconcile(["alice", ...names]));
    row.openOldItem = await measure(m, async () => (await s.openItem("item-0")).part(0, content.fetcher("item-0", 0)));
    rows.push(row);

    const kib = (k: string) => (row[k] as { kib: number }).kib;
    const calls = (k: string) => (row[k] as { calls: number }).calls;
    // Once per session: the first overview reads the history; later calls don't (review 079).
    expect(kib("overviewFirst")).toBeGreaterThan(chainKib / 2);
    expect(kib("overviewAfterRotate")).toBeLessThan(chainKib / 10 + 64);
    expect(kib("openOldItem")).toBeLessThan(chainKib / 10 + 64);
    // Bounded by the roster, not the history.
    expect(kib("openAtFloor")).toBeLessThan(chainKib / 10 + 64);
    expect(kib("rotate")).toBeLessThan(chainKib / 10 + 128);
    // One listing of the team's keys, not one call per member.
    expect(calls("rotate")).toBeLessThan(20);
  }, 600_000);

  it("writes the figures", () => {
    const file = join(tmpdir(), "crypto-convoy-bench.json");
    writeFileSync(file, JSON.stringify(rows, null, 2));
    expect(rows.length).toBe(GRID.length);
  });
});
