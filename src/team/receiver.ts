// The receiving side of a team key transfer (§3.8, D-29): one receiver, one transfer.
import { decryptionFailed, isConvoyError } from "../errors.js";
import { resolveSettings, systemClock, type AnchorStore, type Clock, type RecordStore, type Settings } from "../ports.js";
import { bundleKeyPairs } from "../records/member-keys-wrap.js";
import { encodeRequest, openTransfer } from "../records/transfer.js";
import { CURRENT_SUITE, ready } from "../suites/registry.js";
import { wipePairs, type TeamPorts, type UncheckedBundle } from "./context.js";
import { checkedBundles, loadTeam } from "./load.js";
import { TeamSession } from "./session.js";
import { checkId } from "../encoding/json.js";

export interface ReceiverPorts {
  readonly store: RecordStore;
  /** The team sessions' half of local storage. */
  readonly anchors: AnchorStore;
  readonly clock?: Clock;
  readonly settings?: Settings;
}

export interface TeamKeyReceiver {
  /** Send this to the vault (`exportTeamKeys`) over the integration's channel. */
  readonly request: string;
  /**
   * Opens the vault's transfer and the team (§3.8 steps 3–4). Works once. With no anchor in this
   * context, the session starts from the bundles' anchor floor, as in the vault's (D-48). Throws
   * `UNSUPPORTED_VERSION`, `DECRYPTION_FAILED` (another receiver, account or team, or a second use),
   * `MALFORMED_RECORD`; a bundle not matching its published keys gives an `unverified` session.
   */
  openTeam(ports: ReceiverPorts, transfer: string): Promise<TeamSession>;
}

/** A receiver for one team's keys, in the context that will do that team's work. Loads libsodium. */
export async function createTeamKeyReceiver(accountId: string, teamId: string): Promise<TeamKeyReceiver> {
  checkId(accountId);
  checkId(teamId);
  await ready();
  const suite = CURRENT_SUITE;
  const pair = suite.generateEncryptionKeyPair();
  let used = false;
  return {
    request: encodeRequest(pair.publicKey),
    async openTeam(ports, transfer) {
      if (used) throw decryptionFailed();
      used = true;
      let opened;
      try {
        opened = openTransfer(suite, pair, { accountId, teamId }, transfer);
      } finally {
        suite.wipe(pair.secretKey);
      }
      const unchecked = opened.map((b): UncheckedBundle => ({ memberKeysVersion: b.memberKeysVersion, pairs: bundleKeyPairs(suite, b), floor: b.floor }));
      // The seeds are copied into the key pairs; the encryption secrets are the pairs' own (review 077 D).
      for (const b of opened) suite.wipe(b.signingSeed);
      let teamPorts: TeamPorts | undefined;
      try {
        teamPorts = {
          suite,
          store: ports.store,
          anchors: ports.anchors,
          clock: ports.clock ?? systemClock,
          settings: resolveSettings(ports.settings),
        };
        const { chain, listed } = await loadTeam(teamPorts, accountId, teamId, unchecked);
        const bundles = await checkedBundles(teamPorts, accountId, teamId, unchecked, listed);
        return await TeamSession.open(teamPorts, accountId, teamId, bundles, [], chain);
      } catch (error) {
        // On any failure, the opened keys are wiped: the session never gets them (review 049 I).
        wipePairs(suite, unchecked);
        if (teamPorts && isConvoyError(error, "TRUST_FAILURE")) return TeamSession.failed(teamPorts, accountId, teamId, error);
        throw error;
      }
    },
  };
}
