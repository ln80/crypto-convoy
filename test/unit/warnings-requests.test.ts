// What `vault.warnings()` reads: each count is a budget, so a repeated read fails here (plan 046).
import { describe, expect, it } from "vitest";
import { forgeMemberKeys, strangerKeys } from "../support/forge.js";
import { world, type Device } from "../support/fixtures.js";

async function aliceIn(teams: number) {
  const w = world();
  const alice = await w.account("alice");
  for (let i = 1; i <= teams; i++) await alice.vault.createTeam(`team-${i}`);
  return alice;
}

async function requestsOf({ vault, store }: Device): Promise<number> {
  let requests = 0;
  const [get, list, version] = [store.get.bind(store), store.list.bind(store), store.getAccountKeyVersion.bind(store)];
  store.get = (key) => (requests++, get(key));
  store.list = (query) => (requests++, list(query));
  store.getAccountKeyVersion = (accountId) => (requests++, version(accountId));
  try {
    await vault.warnings();
  } finally {
    Object.assign(store, { get, list, getAccountKeyVersion: version });
  }
  return requests;
}

describe("the requests of warnings()", () => {
  it.each([0, 1, 2, 3])("%i teams: the PIN and recovery wraps, one list of wraps, one list of published keys per team", async (teams) => {
    expect(await requestsOf(await aliceIn(teams))).toBe(3 + teams);
  });

  it("a second bundle in a team costs nothing", async () => {
    const alice = await aliceIn(2);
    await alice.vault.rekey("team-1");
    expect(await requestsOf(alice)).toBe(5);
  });

  it("keys that look foreign cost one more list, however many teams have them", async () => {
    const alice = await aliceIn(3);
    for (const teamId of ["team-1", "team-2"]) {
      const record = { ...forgeMemberKeys("alice", 2, strangerKeys()), teamId };
      await alice.store.commit([{ op: "create", key: { type: "member-keys", teamId, accountId: "alice", memberKeysVersion: 2 }, record }]);
    }
    expect(await requestsOf(alice)).toBe(7);
  });
});
