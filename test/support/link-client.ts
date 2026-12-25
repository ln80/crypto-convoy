// An outside client: no account and no store (§7.3, §7.5).
import { createLinkClient } from "../../src/content/link-client.js";
import { sessionInternals, type TeamSession } from "../../src/team/session.js";

export const outsider = () => createLinkClient();

/** The inbox public key as the integration serves it to its submission page (§15.4): only a post-quantum link needs it. */
export async function servedKey(team: TeamSession, inboxId: string): Promise<string> {
  const record = await sessionInternals(team).ports.store.get({ type: "inbox", teamId: team.teamId, inboxId });
  return (record as { publicKey: string }).publicKey;
}
