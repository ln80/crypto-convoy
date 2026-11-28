/**
 * SP-07: a client never goes back to an older team state. The history below a session's roots is read
 * once per session and kept, pinned by hash, never a root (§5.8, §6.2, plan 043, review 079).
 * Threats: TH-05, TH-38.
 */
import { describe, expect, it } from "vitest";
import { meter } from "../support/meter.js";
import { team } from "../support/teams.js";

const others = ["bob", "carol"];

async function longTeam(versions: number) {
  const t = await team(...others);
  for (let v = t.aliceTeam.currentVersion; v < versions; v++) await t.aliceTeam.owner().rotate({ keep: others });
  return t;
}

describe("SP-07: the history below the roots is read once per session (plan 043)", () => {
  it("after a rotation, the next overview fetches only the versions above what the session holds", async () => {
    const { members } = await longTeam(12);
    const alice = members.alice!;
    const s = await alice.vault.openTeam("team-1");
    await s.owner().overview(others);
    const m = meter(alice.store as never);
    await s.owner().rotate({ keep: others });
    await s.owner().overview(others);
    const fetched = m.chainVersions.flat();
    expect(fetched.filter((v) => v < 12)).toEqual([]);
  });

  it("a session opened while the floor lagged reloads from the floor its open wrote (review 079 D)", async () => {
    const { members } = await longTeam(12);
    const alice = members.alice!;
    // alice's floor still sits at version 1: the vault hasn't opened the team since it was created.
    const s = await alice.vault.openTeam("team-1");
    const m = meter(alice.store as never);
    await s.owner().rotate({ keep: others });
    expect(m.queries.filter((q) => q.type === "team-key-version").every((q) => (q.fromVersion ?? 1) >= 12)).toBe(true);
  });
});
