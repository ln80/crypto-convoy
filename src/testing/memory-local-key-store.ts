import type { LocalAnchor, LocalDevice, LocalKeyStore } from "../ports.js";

/** Whether a value at `next` may replace `stored`: setters only advance (§12, review 057 B). */
const advances = (stored: number | undefined, next: number) => stored === undefined || stored < next;

/** `LocalKeyStore` in memory: one device's state, lost when the object is dropped. Setters only advance. */
export class MemoryLocalKeyStore implements LocalKeyStore {
  readonly #devices = new Map<string, LocalDevice>();
  readonly #versions = new Map<string, number>();
  readonly #anchors = new Map<string, LocalAnchor>();
  readonly #vaultAnchors = new Map<string, LocalAnchor>();

  async getDevice(accountId: string) {
    const device = this.#devices.get(accountId);
    return device ? { deviceId: device.deviceId, deviceKey: device.deviceKey.slice() } : null;
  }
  async setDevice(accountId: string, device: LocalDevice) {
    this.#devices.set(accountId, { deviceId: device.deviceId, deviceKey: device.deviceKey.slice() });
  }
  async deleteDevice(accountId: string) {
    this.#devices.delete(accountId);
  }
  async getAccountKeyVersion(accountId: string) {
    return this.#versions.get(accountId) ?? null;
  }
  async setAccountKeyVersion(accountId: string, version: number) {
    if (advances(this.#versions.get(accountId), version)) this.#versions.set(accountId, version);
  }
  async getAnchor(accountId: string, teamId: string) {
    const anchor = this.#anchors.get(`${accountId}\0${teamId}`);
    return anchor ? { version: anchor.version, hash: anchor.hash.slice() } : null;
  }
  async setAnchor(accountId: string, teamId: string, anchor: LocalAnchor) {
    if (!advances(this.#anchors.get(`${accountId}\0${teamId}`)?.version, anchor.version)) return;
    this.#anchors.set(`${accountId}\0${teamId}`, { version: anchor.version, hash: anchor.hash.slice() });
  }
  async deleteAnchor(accountId: string, teamId: string) {
    this.#anchors.delete(`${accountId}\0${teamId}`);
  }
  async getVaultAnchor(accountId: string, teamId: string) {
    const anchor = this.#vaultAnchors.get(`${accountId}\0${teamId}`);
    return anchor ? { version: anchor.version, hash: anchor.hash.slice() } : null;
  }
  async setVaultAnchor(accountId: string, teamId: string, anchor: LocalAnchor) {
    if (!advances(this.#vaultAnchors.get(`${accountId}\0${teamId}`)?.version, anchor.version)) return;
    this.#vaultAnchors.set(`${accountId}\0${teamId}`, { version: anchor.version, hash: anchor.hash.slice() });
  }
  async deleteVaultAnchor(accountId: string, teamId: string) {
    this.#vaultAnchors.delete(`${accountId}\0${teamId}`);
  }
}
