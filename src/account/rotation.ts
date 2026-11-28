// Rotating the account key (§5.7, D-10, SP-11).
import { ConvoyError, isConvoyError } from "../errors.js";
import { callPort, type WriteOp } from "../ports.js";
import { createMemberKeysWrap, memberKeysWrapToJson } from "../records/member-keys-wrap.js";
import type { AccountPorts, OpenAccount } from "./context.js";
import { createWrap, wrapKey } from "./context.js";
import { openRecoveryPublicKey, type AccountKeyWrap } from "../records/account-key-wrap.js";
import { openedWraps } from "./member-custody.js";
import { commit, deviceWrap, pinWrap, readWrap, recoveryWrap, verifyPhrase } from "./unlock-methods.js";

/** The PIN and recovery wraps of a version, as stored (§5.7 step 1): what a concurrent change would alter. */
export interface CredentialSnapshot {
  readonly pin: string;
  readonly recovery: string;
}

/** Same JSON whatever the key order: the comparison is of values. */
function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.keys(value as Record<string, unknown>).sort().map((k) => `${JSON.stringify(k)}:${stableJson((value as Record<string, unknown>)[k])}`);
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value ?? null);
}

/** §5.7 step 1, read before any other step of `rotate` or `secureAccount` (review 074 B). */
export async function credentialSnapshot(ports: AccountPorts, account: OpenAccount): Promise<CredentialSnapshot> {
  const read = (method: "pin" | "recovery") =>
    callPort(() => ports.store.get(wrapKey({ accountId: account.accountId, accountKeyVersion: account.version, method })));
  const pin = stableJson(await read("pin"));
  const recovery = stableJson(await read("recovery"));
  return { pin, recovery };
}

/**
 * Re-wraps every member keys bundle under a new account key version, with the current-device
 * wrap, the recovery wrap (the current phrase is required, and kept unless `newPhrase` replaces
 * it, D-41, D-45), and the PIN wrap if a new PIN is given (else no PIN until one is set, D-40),
 * switched in one atomic batch. Member keys don't change, and each bundle keeps its anchor floor
 * (D-52): the floor moves only along a verified chain.
 *
 * The slow steps come first and the listing last (§5.7 step 5): a PIN or recovery wrap changed since
 * `snapshot` is `STALE_VERSION`, never undone, and the member keys wraps are listed right before the
 * switch, so what other devices wrote at this version until then is carried (review 073 C, 074).
 * A switch the store stored but reported failed is adopted (review 073 B).
 */
export async function rotateAccount(
  ports: AccountPorts,
  current: OpenAccount,
  input: { phrase: string; newPhrase?: string; newPin?: string },
  snapshot?: CredentialSnapshot,
): Promise<{ account: OpenAccount; teams: string[] }> {
  const { suite, deviceKeys } = ports;
  const { accountId } = current;
  // An open vault alone can't rotate (D-41): the current phrase proves the account, and is kept.
  if (typeof input?.phrase !== "string") throw new ConvoyError("MALFORMED_RECORD");
  const before = snapshot ?? (await credentialSnapshot(ports, current));
  await verifyPhrase(ports, current, input.phrase);

  const next: OpenAccount = { accountId, version: current.version + 1, key: suite.randomBytes(suite.sizes.key) };
  const ops: WriteOp[] = [];
  // The slow steps: one PIN evaluation at most, never repeated (§5.1).
  if (input.newPin !== undefined) ops.push(createWrap(await pinWrap(ports, next, input.newPin)));
  const recovery = recoveryWrap(ports, next, input.newPhrase ?? input.phrase);
  ops.push(createWrap(recovery));

  // Last, right before the switch: the credentials unchanged, then one listing (§5.7 step 5).
  const now = await credentialSnapshot(ports, current);
  if (now.pin !== before.pin || now.recovery !== before.recovery) {
    suite.wipe(next.key);
    throw new ConvoyError("STALE_VERSION");
  }
  const teams = new Set<string>();
  // Every wrap that opens, unchecked against its published keys: opening the team checks them, and a
  // rotation can't then be blocked by a planted bundle, nor made to drop a real one (D-58).
  const seen = new Set<string>();
  for (const { wrap, bundle } of await openedWraps(ports, current)) {
    const context = { accountId, teamId: wrap.teamId, memberKeysVersion: wrap.memberKeysVersion, accountKeyVersion: next.version };
    // A wrap listed twice is re-wrapped once (review 059 D): the batch would otherwise create one identity twice.
    const identity = `${wrap.teamId}\0${wrap.memberKeysVersion}`;
    if (seen.has(identity)) {
      suite.wipe(bundle.signingSeed, bundle.encryptionSecretKey);
      continue;
    }
    seen.add(identity);
    const rewrapped = createMemberKeysWrap(suite, context, next.key, bundle);
    teams.add(wrap.teamId);
    suite.wipe(bundle.signingSeed, bundle.encryptionSecretKey);
    ops.push({ op: "create", key: { type: "member-keys-wrap", ...context }, record: memberKeysWrapToJson(rewrapped) });
  }
  const device = await callPort(() => deviceKeys.getDevice(accountId));
  // An all-zero local key is no device (review 072 A): the next PIN or phrase unlock registers one.
  if (device && !suite.isZero(device.deviceKey)) ops.push(createWrap(deviceWrap(ports, next, device)));
  ops.push({ op: "set-account-key-version", accountId, expected: current.version, accountKeyVersion: next.version });

  try {
    await commit(ports, ops);
  } catch (error) {
    if (!isConvoyError(error, "STORE_ERROR") || !(await stored(ports, next, recovery))) {
      // Not stored: the new key opens nothing, and leaves no copy (review 075 D).
      suite.wipe(next.key);
      throw error;
    }
  }
  await callPort(() => deviceKeys.setAccountKeyVersion(accountId, next.version));
  // The teams re-wrapped, from this one listing: `secureAccount` re-keys exactly these (review 059 C).
  return { account: next, teams: [...teams] };
}

/**
 * Whether a switch the store reported failed was stored (§5.7 step 6): the version is the new one, and
 * its recovery wrap opens under the new key, which only this rotation holds, to the key it wrote.
 */
async function stored(ports: AccountPorts, next: OpenAccount, written: AccountKeyWrap): Promise<boolean> {
  try {
    if ((await callPort(() => ports.store.getAccountKeyVersion(next.accountId))) !== next.version) return false;
    const read = await readWrap(ports, { accountId: next.accountId, accountKeyVersion: next.version, method: "recovery" });
    if (read.state !== "readable") return false;
    const key = openRecoveryPublicKey(read.wrap, next.key);
    const expected = openRecoveryPublicKey(written, next.key);
    return ports.suite.equal(key, expected);
  } catch (error) {
    if (isConvoyError(error)) return false;
    throw error;
  }
}
