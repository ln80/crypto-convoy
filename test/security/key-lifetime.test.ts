/**
 * SP-01: The server never holds a key that opens items.
 * Threats: TH-01, TH-29.
 *
 * Key lifetimes across awaits (plan 040): every public operation, interrupted at every await by
 * `lock()`, a second unlock, `close()` or `discard()`, never runs a primitive on a wiped key, and
 * never reads a wiped key's failure as "not mine". Replaces the reviewers' hand-run sweeps (reviews
 * 063 to 071); the targeted record checks of reviews 067 B and 069 A stay in `server-view.test.ts`.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Vault } from "../../src/account/vault.js";
import { isConvoyError } from "../../src/errors.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { createTeamKeyReceiver } from "../../src/team/receiver.js";
import { ContentStore } from "../support/content-store.js";
import { FAST, POST_QUANTUM, world } from "../support/fixtures.js";
import { outsider, servedKey } from "../support/link-client.js";
import { encryptItemPart, sealItem } from "../../src/records/item.js";
import { openedItem } from "../../src/content/items.js";
import { forgeMemberKeys, strangerKeys, unguardedSuite } from "../support/forge.js";

// ---- The spy: which primitives saw an all-zero key, and which ran with one. ----

type KeyOf = (args: unknown[]) => Uint8Array;
const KEYED: Record<string, KeyOf> = {
  aeadEncrypt: (a) => a[0] as Uint8Array,
  aeadDecrypt: (a) => a[0] as Uint8Array,
  streamPush: (a) => a[0] as Uint8Array,
  streamPull: (a) => a[0] as Uint8Array,
  sealOpen: (a) => (a[0] as { secretKey: Uint8Array }).secretKey,
  // libsodium signs with the seed half.
  sign: (a) => (a[0] as Uint8Array).subarray(0, 32),
  signingKeyPair: (a) => a[0] as Uint8Array,
  encryptionPublicKey: (a) => a[0] as Uint8Array,
  keyedHash: (a) => a[0] as Uint8Array,
};
/** A zero key passed to a primitive: never allowed in any run. */
const tried: string[] = [];
/** A primitive that returned with a zero key: never allowed at all. */
const used: string[] = [];

beforeAll(() => {
  // Both suites: the post-quantum one copies cc1's functions, so a spy on cc1 alone misses its calls.
  const watched = [
    ...[cc1, cc1Xwing].flatMap((suite) => Object.entries(KEYED).map(([name, keyOf]) => ({ target: suite as object, name, keyOf }))),
    { target: cc1Xwing.kem! as object, name: "decapsulate", keyOf: (a: unknown[]) => a[0] as Uint8Array },
  ];
  for (const { target, name, keyOf } of watched) {
    const methods = target as Record<string, (...args: unknown[]) => unknown>;
    const original = methods[name]!.bind(target);
    vi.spyOn(methods, name).mockImplementation((...args: unknown[]) => {
      const zero = cc1.isZero(keyOf(args));
      if (zero) tried.push(name);
      const result = original(...args);
      if (zero) used.push(name);
      return result;
    });
  }
});
afterAll(() => vi.restoreAllMocks());

// ---- One race: start `op`, interrupt after `depth` microtasks, check the invariant. ----

// The wiped-key error isn't among them: it means a call lost its key, a bug the guard only contains.
const EXPECTED_FAILURE = /vault is locked|session is closed|sealed or discarded|crypto-convoy: closed/;

async function ticks(depth: number): Promise<void> {
  for (let i = 0; i < depth; i++) await Promise.resolve();
}

/** How many microtasks `op` takes to settle uninterrupted: the depths a sweep must cover. */
async function depthOf(op: () => Promise<unknown>): Promise<number> {
  let done = false;
  const settled = op().then(
    () => undefined,
    () => undefined,
  ).finally(() => (done = true));
  let n = 0;
  while (!done && n < 10_000) {
    await Promise.resolve();
    n++;
  }
  await settled;
  return n;
}

async function race(label: string, op: () => Promise<unknown>, depth: number, interrupt: () => unknown): Promise<boolean> {
  tried.length = 0;
  used.length = 0;
  const settled = op().then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, error }),
  );
  await ticks(depth);
  const other = Promise.resolve().then(interrupt);
  const result = await settled;
  await other.catch(() => undefined);
  const at = `${label} at depth ${depth}`;
  expect(used, `${at}: a primitive ran on a wiped key`).toEqual([]);
  // Rejected runs too: a call that tried a wiped key lost it, whatever it returned (review 073 A).
  expect(tried, `${at}: a wiped key was tried`).toEqual([]);
  if (!result.ok) {
    const error = result.error as Error;
    expect(isConvoyError(error) || EXPECTED_FAILURE.test(error.message), `${at}: unexpected failure ${error.message}`).toBe(true);
  }
  return result.ok;
}

/** Sweeps every depth the uninterrupted operation takes, and one past it; `prepare` runs before each. */
async function sweep<C>(
  label: string,
  prepare: (depth: number) => Promise<C>,
  op: (c: C) => Promise<unknown>,
  interrupt: (c: C) => unknown,
  after: (c: C, ok: boolean) => Promise<void> = async () => undefined,
): Promise<void> {
  const n = await depthOf(async () => op(await prepare(-1)));
  const step = n > 80 ? 2 : 1;
  for (let depth = 0; depth <= n + 1; depth += step) {
    const c = await prepare(depth);
    const ok = await race(label, () => op(c), depth, () => interrupt(c));
    await after(c, ok);
  }
}

// ---- Fixtures ----

const PIN = "1234";

/** Opens a vault the race may have locked: the device first, the phrase if a rotation left none. */
async function reopen(vault: Vault, phrase: string): Promise<void> {
  if (vault.isUnlocked) return;
  try {
    await vault.unlock();
  } catch {
    await vault.recover(phrase, PIN);
  }
}

async function accountWithTeam(accountId: string) {
  const w = world({ budget: 10_000 });
  const a = await w.account(accountId, PIN);
  await a.vault.createTeam("base");
  return { w, a };
}

const text = (s: string) => new TextEncoder().encode(s);

async function* chunks(...parts: string[]) {
  for (const part of parts) yield text(part);
}

async function drain(stream: AsyncIterable<Uint8Array>): Promise<void> {
  for await (const _ of stream);
}

// ---- The table ----

describe("SP-01: no primitive runs on a key wiped during the call (plan 040)", () => {
  describe("vault operations, interrupted by lock() or a second unlock", () => {
    // A fresh account per call: rotations and new teams would otherwise grow every later sweep.
    const calls: [string, (vault: Vault, phrase: string) => Promise<unknown>][] = [
      ["createTeam", (vault) => vault.createTeam(`c-${Math.random().toString(36).slice(2)}`)],
      ["openTeam", async (vault) => (await vault.openTeam("base")).close()],
      ["changePin", (vault, phrase) => vault.changePin(PIN, { phrase })],
      ["rotate", (vault, phrase) => vault.rotate({ phrase })],
      ["secureAccount", (vault, phrase) => vault.secureAccount({ phrase })],
      ["rekey", (vault, phrase) => vault.rekey("base", { phrase })],
      ["warnings", (vault) => vault.warnings()],
      ["listDevices", (vault) => vault.listDevices()],
      ["exportTeamKeys", async (vault) => vault.exportTeamKeys("base", (await createTeamKeyReceiver("alice", "base")).request)],
    ];
    const SECOND_UNLOCK = ["createTeam", "changePin", "rotate", "openTeam"];

    // Foreign keys in a team make `warnings()` list and open the wraps again (plan 046).
    const withForeignKeys = async (a: Awaited<ReturnType<typeof accountWithTeam>>["a"]) => {
      const record = { ...forgeMemberKeys("alice", 2, strangerKeys()), teamId: "base" };
      await a.store.commit([{ op: "create", key: { type: "member-keys", teamId: "base", accountId: "alice", memberKeysVersion: 2 }, record }]);
    };

    it("publishing a post-quantum key, opening or exporting a cc1 team (§15.2)", async () => {
      const w = world({ budget: 10_000, settings: FAST });
      const first = await w.account("alice", PIN);
      await first.vault.createTeam("base");
      const a = await w.device("alice", { settings: POST_QUANTUM });
      await a.vault.unlockWithPin(PIN);
      // Refused each time, so every run tries again.
      let tries = 0;
      a.store.onCommit((ops) => {
        if (ops.some((op) => "key" in op && op.key.type === "member-kem")) {
          tries++;
          throw new Error("refused");
        }
      });
      const { request } = await createTeamKeyReceiver("alice", "base");
      const ready = () => reopen(a.vault, first.recoveryPhrase);
      await sweep("open, publishing / lock()", ready, async () => (await a.vault.openTeam("base")).close(), () => a.vault.lock());
      expect(tries).toBeGreaterThan(1);
      await sweep("export, publishing / lock()", ready, () => a.vault.exportTeamKeys("base", request), () => a.vault.lock());
    }, 240_000);

    it("warnings() holds no member private key while it waits for the server (plan 046)", async () => {
      const { a } = await accountWithTeam("alice");
      await a.vault.createTeam("second");
      await withForeignKeys(a);
      const seeds = vi.mocked(cc1.signingKeyPair);
      const secrets = vi.mocked(cc1.encryptionPublicKey);
      seeds.mockClear();
      secrets.mockClear();
      const held = () => [
        ...seeds.mock.calls.map(([seed]) => seed),
        ...seeds.mock.results.map((r) => (r.value as { secretKey: Uint8Array }).secretKey),
        ...secrets.mock.calls.map(([secret]) => secret),
      ];
      const wiped = () => held().every((key) => cc1.isZero(key));
      const [get, list] = [a.store.get.bind(a.store), a.store.list.bind(a.store)];
      a.store.get = async (key) => (expect(wiped()).toBe(true), get(key));
      a.store.list = async (query) => (expect(wiped()).toBe(true), list(query));
      expect((await a.vault.warnings()).map((w) => w.code)).toEqual(["foreign-member-keys"]);
      expect(wiped()).toBe(true);
      // Two teams, opened by the first listing and by the re-check: three keys each time.
      expect(held()).toHaveLength(12);
    });

    it("warnings(), the re-check included", async () => {
      const { a } = await accountWithTeam("alice");
      await withForeignKeys(a);
      const answers: unknown[] = [];
      await sweep(
        "warnings / lock()",
        () => reopen(a.vault, a.recoveryPhrase),
        async () => answers.push(...(await a.vault.warnings()).map((w) => w.code)),
        () => a.vault.lock(),
      );
      expect(new Set(answers)).toEqual(new Set(["foreign-member-keys"]));
    });

    it.each(calls)("%s", async (name, call) => {
      const { a } = await accountWithTeam("alice");
      const { vault, recoveryPhrase: phrase } = a;
      const ready = async () => reopen(vault, phrase);
      await sweep(`${name} / lock()`, ready, () => call(vault, phrase), () => vault.lock(), async () => {
        expect(vault.isUnlocked).toBe(false);
        await reopen(vault, phrase);
      });
      if (SECOND_UNLOCK.includes(name)) {
        await sweep(`${name} / second unlock`, ready, () => call(vault, phrase), () => vault.unlock(), () => reopen(vault, phrase));
      }
    }, 120_000);

    it("revokeDevice", async () => {
      const { w, a } = await accountWithTeam("alice");
      const { vault, recoveryPhrase: phrase } = a;
      await sweep(
        "revokeDevice / lock()",
        async () => {
          await reopen(vault, phrase);
          const other = await w.device("alice");
          await other.vault.unlockWithPin(PIN);
          return (await other.vault.listDevices()).find((d) => d.current)!.deviceId;
        },
        (deviceId) => vault.revokeDevice(deviceId),
        () => vault.lock(),
        async () => {
          expect(vault.isUnlocked).toBe(false);
          await reopen(vault, phrase);
        },
      );
    }, 120_000);

    it("joining and leaving", async () => {
      const { w, a } = await accountWithTeam("alice");
      const b = await w.account("bob", PIN);
      let id = 0;
      await sweep(
        "joinTeam / lock()",
        async () => {
          await reopen(b.vault, b.recoveryPhrase);
          const teamId = `j-${id++}`;
          await a.vault.createTeam(teamId);
          return teamId;
        },
        (teamId) => b.vault.joinTeam(teamId),
        () => b.vault.lock(),
        async () => expect(b.vault.isUnlocked).toBe(false),
      );
      await sweep(
        "leaveTeam / lock()",
        async () => {
          await reopen(b.vault, b.recoveryPhrase);
          const teamId = `l-${id++}`;
          await a.vault.createTeam(teamId);
          await b.vault.joinTeam(teamId);
          return teamId;
        },
        (teamId) => b.vault.leaveTeam(teamId),
        () => b.vault.lock(),
        async () => expect(b.vault.isUnlocked).toBe(false),
      );
    }, 240_000);

    it("confirmRecoveryPhrase", async () => {
      const { a } = await accountWithTeam("carol");
      await sweep(
        "confirmRecoveryPhrase / lock()",
        async () => {
          if (!a.vault.isUnlocked) await a.vault.unlock();
          return a.vault.beginRecoverySetup().recoveryPhrase;
        },
        (phrase) => a.vault.confirmRecoveryPhrase(phrase, { currentPin: PIN }),
        () => a.vault.lock(),
        async () => expect(a.vault.isUnlocked).toBe(false),
      );
    }, 240_000);
  });

  describe("unlocks, interrupted by lock() (review 071 E)", () => {
    it("unlockWithPin, unlock and recover stay locked", async () => {
      const { a } = await accountWithTeam("dave");
      const { vault, recoveryPhrase: phrase } = a;
      const locked = async () => {
        if (vault.isUnlocked) vault.lock();
      };
      for (const [name, call] of [
        ["unlockWithPin", () => vault.unlockWithPin(PIN)],
        ["unlock", () => vault.unlock()],
        ["recover", () => vault.recover(phrase, PIN)],
      ] as const) {
        await sweep(`${name} / lock()`, locked, call, () => vault.lock(), async () => expect(vault.isUnlocked).toBe(false));
      }
    }, 240_000);
  });

  describe("team sessions, interrupted by close()", () => {
    it("writes, owner calls and reads", async () => {
      const { a } = await accountWithTeam("erin");
      const content = new ContentStore();
      const setup = await a.vault.openTeam("base");
      const first = setup.beginItem();
      content.put("item-0", 0, first.addPart(text("history")));
      await first.seal("item-0");
      const { linkKey } = await setup.createInbox("inbox-0");
      const inboxPublicKey = await servedKey(setup, "inbox-0");
      const sub = (await outsider()).beginSubmission(linkKey, "base", "inbox-0", inboxPublicKey);
      content.put("sub-0", 0, sub.addPart(text("submitted")));
      content.putRecord("sub-0", await sub.seal("sub-0"));
      setup.close();

      let id = 0;
      const session = async () => a.vault.openTeam("base");
      const closed = async (s: Awaited<ReturnType<typeof session>>) => expect(() => s.beginItem()).toThrow(/session is closed/);
      const calls: [string, (s: Awaited<ReturnType<typeof session>>) => Promise<unknown>][] = [
        [
          "seal",
          async (s) => {
            const draft = s.beginItem();
            draft.addPart(text("secret"));
            return draft.seal(`s-${id++}`);
          },
        ],
        [
          "seal with a part stream",
          async (s) => {
            const draft = s.beginItem();
            await drain(draft.addPartStream(chunks("streamed", "secret")));
            return draft.seal(`p-${id++}`);
          },
        ],
        ["createInbox", (s) => s.createInbox(`i-${id++}`)],
        ["shareLinkKey", (s) => s.shareLinkKey("item-0")],
        ["shareItem", (s) => s.shareItem("item-0", "share-0")],
        ["owner().rotate", (s) => s.owner().rotate({ keep: [] })],
        ["createInvite", (s) => s.owner().createInvite()],
        ["inviteAnchor", (s) => s.inviteAnchor()],
        ["reconcile", (s) => s.owner().reconcile([])],
        ["openItem, part", async (s) => (await s.openItem("item-0")).part(0, content.fetcher("item-0", 0))],
        ["openSubmission, part", async (s) => (await s.openSubmission("inbox-0", "sub-0", content.record("sub-0"))).part(0, content.fetcher("sub-0", 0))],
      ];
      for (const [name, call] of calls) {
        await sweep(`${name} / close()`, session, call, (s) => s.close(), closed);
      }
    }, 240_000);
  });

  describe("drafts and opened items, interrupted by discard() or close()", () => {
    it("seals, streams and part reads", async () => {
      const { a } = await accountWithTeam("frank");
      const content = new ContentStore();
      const s = await a.vault.openTeam("base");
      const first = s.beginItem();
      content.put("item-0", 0, first.addPart(text("history")));
      await first.seal("item-0");
      const { linkKey } = await s.createInbox("inbox-0");
      const inboxPublicKey = await servedKey(s, "inbox-0");
      let id = 0;

      const item = () => {
        const draft = s.beginItem();
        draft.addPart(text("secret"));
        return Promise.resolve(draft);
      };
      await sweep("seal / discard()", item, (d) => d.seal(`d-${id++}`), (d) => d.discard());
      await sweep(
        "part stream / discard()",
        async () => s.beginItem(),
        async (d) => {
          await drain(d.addPartStream(chunks("streamed", "secret")));
          return d.seal(`ds-${id++}`);
        },
        (d) => d.discard(),
      );
      await sweep(
        "submission seal / discard()",
        async () => {
          const d = (await outsider()).beginSubmission(linkKey, "base", "inbox-0", inboxPublicKey);
          d.addPart(text("submitted"));
          return d;
        },
        (d) => d.seal(`sd-${id++}`),
        (d) => d.discard(),
      );
      await sweep(
        "part / item close()",
        () => s.openItem("item-0"),
        (opened) => opened.part(0, content.fetcher("item-0", 0)),
        (opened) => opened.close(),
      );
      await sweep(
        "partStream / item close()",
        () => s.openItem("item-0"),
        (opened) => drain(opened.partStream(0, async () => chunks2(content.get("item-0", 0)))),
        (opened) => opened.close(),
      );
    }, 240_000);
  });
});

async function* chunks2(...parts: Uint8Array[]) {
  for (const part of parts) yield part;
}

describe("SP-01: a buffered part read started before close() keeps its key (review 073 A)", () => {
  const input = { teamId: "team-1", itemId: "item-1", teamKeyVersion: 1, createdBy: "alice", createdAt: 1 };
  const ports = { suite: cc1, settings: { maxBufferedSize: 1 << 20 } } as unknown as Parameters<typeof openedItem>[0];
  const entryOf = (ciphertext: { ciphertext: Uint8Array; hash: Uint8Array }) => ({ index: 0, ciphertextSize: ciphertext.ciphertext.length, ciphertextHash: ciphertext.hash, meta: new Uint8Array(0) });

  it("a part planted under the zero key never opens, close() during the fetch or not", async () => {
    const itemKey = cc1.randomBytes(32);
    const planted = encryptItemPart(unguardedSuite, new Uint8Array(32), 0, text("planted"));
    const record = sealItem(cc1, input, cc1.randomBytes(32), itemKey, [entryOf(planted)]);
    const opened = openedItem(ports, record, itemKey.slice());
    await expect(
      opened.part(0, async () => {
        opened.close();
        return planted.ciphertext;
      }),
    ).rejects.toEqual(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("a real part whose read began before close() completes", async () => {
    const itemKey = cc1.randomBytes(32);
    const real = encryptItemPart(cc1, itemKey, 0, text("history"));
    const record = sealItem(cc1, input, cc1.randomBytes(32), itemKey, [entryOf(real)]);
    const opened = openedItem(ports, record, itemKey.slice());
    const plaintext = await opened.part(0, async () => {
      opened.close();
      return real.ciphertext;
    });
    expect(new TextDecoder().decode(plaintext)).toBe("history");
  });
});

describe("SP-01: a read racing a reload of its session still opens a valid item (review 076 E)", () => {
  it("openItem of an older item while the session reloads, at every depth", async () => {
    const { team } = await import("../support/teams.js");
    const { sessionInternals } = await import("../../src/team/session.js");
    const { aliceTeam, members } = await team("bob");
    const draft = aliceTeam.beginItem();
    draft.addPart(text("history"));
    await draft.seal("item-1");
    const bob = await members.bob!.vault.openTeam("team-1");
    const failures: string[] = [];
    for (let depth = 0; depth < 60; depth++) {
      // A new version each trial: the reload moves bob's access, and clears its key cache, mid-read.
      await aliceTeam.owner().rotate({ keep: ["bob"] });
      const reloading = sessionInternals(bob).reload();
      await ticks(depth);
      await bob.openItem("item-1").then(
        () => undefined,
        (e: Error) => failures.push(`${depth}: ${e.message}`),
      );
      await reloading;
    }
    expect(failures).toEqual([]);
  }, 120_000);
});
