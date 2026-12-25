/** A key wiped while a call used it never reaches a record or a "not mine" decision (plan 040, review 071). */
import { describe, expect, it, vi } from "vitest";
import { vaultInternals } from "../../src/account/vault.js";
import { assertLive } from "../../src/blocks/live.js";
import { isConvoyError } from "../../src/errors.js";
import { createMemberKem, deriveKemKeyPair } from "../../src/records/member-kem.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { world } from "../support/fixtures.js";

const WIPED = /a key was used after it was wiped/;
const zeros = (n = 32) => new Uint8Array(n);

function plainError(run: () => unknown): Error {
  try {
    run();
  } catch (error) {
    expect(isConvoyError(error)).toBe(false);
    return error as Error;
  }
  throw new Error("expected a throw");
}

describe("the suite refuses a wiped key where it would produce something", () => {
  it("encryption, streams and signing throw a plain Error on an all-zero key", () => {
    const nonce = cc1.randomBytes(24);
    expect(plainError(() => cc1.aeadEncrypt(zeros(), nonce, zeros(1), zeros(1))).message).toMatch(WIPED);
    expect(plainError(() => cc1.streamPush(zeros())).message).toMatch(WIPED);
    expect(plainError(() => cc1.sign(zeros(64), zeros(1))).message).toMatch(WIPED);
  });

  it("signing refuses a wiped seed half: libsodium would sign garbage with it (review 071 C)", () => {
    const { secretKey } = cc1.signingKeyPair(cc1.generateSigningSeed());
    secretKey.fill(0, 0, 32);
    expect(plainError(() => cc1.sign(secretKey, zeros(1))).message).toMatch(WIPED);
  });

  it("no X-Wing key is derived from a wiped seed: anyone could compute it (§15.2)", () => {
    const context = { teamId: "team-1", accountId: "alice", memberKeysVersion: 1 };
    const { secretKey } = cc1.signingKeyPair(cc1.generateSigningSeed());
    expect(() => deriveKemKeyPair(cc1Xwing, context, secretKey)).not.toThrow();
    secretKey.fill(0, 0, 32);
    expect(plainError(() => deriveKemKeyPair(cc1Xwing, context, secretKey)).message).toMatch(WIPED);
    expect(plainError(() => createMemberKem(cc1Xwing, context, secretKey)).message).toMatch(WIPED);
  });

  it("decryption doesn't check: a wrong key fails as it always did (review 071 A, B)", () => {
    const key = cc1.randomBytes(32);
    const nonce = cc1.randomBytes(24);
    const ciphertext = cc1.aeadEncrypt(key, nonce, zeros(1), zeros(8));
    expect(() => cc1.aeadDecrypt(zeros(), nonce, zeros(1), ciphertext)).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  it("assertLive passes live keys and throws on any zeroed one", () => {
    expect(() => assertLive(cc1, cc1.randomBytes(32), cc1.randomBytes(64))).not.toThrow();
    expect(plainError(() => assertLive(cc1, cc1.randomBytes(32), zeros())).message).toMatch(WIPED);
  });
});

describe("a wiped key is never read as absent (review 071 A)", () => {
  it("rotate() under a wiped account key throws, and commits nothing, instead of dropping every team", async () => {
    const w = world();
    const a = await w.account("alice");
    await a.vault.createTeam("team-1");
    const list = a.store.list.bind(a.store);
    // A regression of review 069 A's hold: the key the rotation holds is zeroed while it lists the wraps.
    vi.spyOn(a.store, "list").mockImplementation(async (query) => {
      const result = await list(query);
      if (query.type === "member-keys-wrap") cc1.wipe(vaultInternals(a.vault).account().key);
      return result;
    });
    await expect(a.vault.rotate({ phrase: a.recoveryPhrase, newPin: "9999" })).rejects.toThrow(WIPED);
    vi.restoreAllMocks();
    expect(await a.store.list({ type: "member-keys-wrap", accountId: "alice", accountKeyVersion: 2 })).toHaveLength(0);
    expect(await a.store.list({ type: "member-keys-wrap", accountId: "alice", accountKeyVersion: 1 })).toHaveLength(1);
  });
});

describe("a zeroed local device key is no registration, as any unreadable one (D-58, review 072 A)", () => {
  it("unlock() reports it unregistered; the PIN registers the device again", async () => {
    const w = world();
    const a = await w.account("alice");
    a.vault.lock();
    const device = (await a.localKeys.getDevice("alice"))!;
    await a.localKeys.setDevice("alice", { deviceId: device.deviceId, deviceKey: zeros() });
    await expect(a.vault.unlock()).rejects.toEqual(expect.objectContaining({ code: "DEVICE_NOT_REGISTERED" }));
    await a.vault.unlockWithPin(a.pin);
    expect(cc1.isZero((await a.localKeys.getDevice("alice"))!.deviceKey)).toBe(false);
    a.vault.lock();
    await a.vault.unlock();
    expect(a.vault.isUnlocked).toBe(true);
  });

  it("recover() registers the device again", async () => {
    const w = world();
    const a = await w.account("alice");
    a.vault.lock();
    const device = (await a.localKeys.getDevice("alice"))!;
    await a.localKeys.setDevice("alice", { deviceId: device.deviceId, deviceKey: zeros() });
    await a.vault.recover(a.recoveryPhrase, a.pin);
    a.vault.lock();
    await a.vault.unlock();
    expect(a.vault.isUnlocked).toBe(true);
  });

  it("a rotation skips it: no wrap under the zero key, and the PIN registers the device afterwards", async () => {
    const w = world();
    const a = await w.account("alice");
    await a.vault.createTeam("team-1");
    const device = (await a.localKeys.getDevice("alice"))!;
    await a.localKeys.setDevice("alice", { deviceId: device.deviceId, deviceKey: zeros() });
    await a.vault.rotate({ phrase: a.recoveryPhrase, newPin: a.pin });
    const wraps = await a.store.list({ type: "account-key-wrap", accountId: "alice", accountKeyVersion: 2 });
    expect(wraps.filter((json) => (json as { method?: string }).method === "device")).toHaveLength(0);
    a.vault.lock();
    await expect(a.vault.unlock()).rejects.toEqual(expect.objectContaining({ code: "DEVICE_NOT_REGISTERED" }));
    await a.vault.unlockWithPin(a.pin);
    a.vault.lock();
    await a.vault.unlock();
    expect(a.vault.isUnlocked).toBe(true);
  });
});

describe("lock() wins over an unlock in flight (review 071 E)", () => {
  it.each(["unlockWithPin", "unlock", "recover"] as const)("%s started before lock() leaves the vault locked", async (method) => {
    const w = world();
    const a = await w.account("alice");
    a.vault.lock();
    const unlocking =
      method === "unlockWithPin" ? a.vault.unlockWithPin(a.pin) : method === "unlock" ? a.vault.unlock() : a.vault.recover(a.recoveryPhrase, "5678");
    a.vault.lock();
    await expect(unlocking).rejects.toThrow(/the vault is locked/);
    expect(a.vault.isUnlocked).toBe(false);
    // A later unlock works as before.
    await a.vault.unlock();
    expect(a.vault.isUnlocked).toBe(true);
  });

  it("setup() locked before it finishes leaves the vault locked, and the PIN unlocks the account", async () => {
    const w = world();
    const d = await w.device("bob");
    const setting = d.vault.setup("1234");
    d.vault.lock();
    await expect(setting).rejects.toThrow(/the vault is locked/);
    expect(d.vault.isUnlocked).toBe(false);
    await d.vault.unlockWithPin("1234");
    expect(d.vault.isUnlocked).toBe(true);
  });
});
