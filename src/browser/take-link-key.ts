// Reading a link value from the URL fragment and removing it at once (§3.5, D-22).
import { decodeInboxLink, decodeLinkKey, decodeShareSecret } from "../encoding/link.js";

export interface TakeLinkKeyOptions {
  /** Defaults to `window.location`. */
  readonly location?: Pick<Location, "hash" | "href">;
  /** Defaults to `window.history`. */
  readonly history?: Pick<History, "replaceState" | "state">;
  /**
   * Leaves a valid key in the address, so the page survives a reload (D-22). The key then stays
   * readable by the page's scripts and part of any address the user copies while the page is open.
   * An invalid value is removed either way.
   */
  readonly keep?: boolean;
  /**
   * `"share"` on the page that opens shares (D-71): takes a share's secret, and only that. Without
   * it, a share's secret is refused, like any unknown value.
   * `"inbox"` on the page that submits to inboxes: takes an inbox's public key or, for a
   * post-quantum inbox, the hash of it (§15.4), refused without it.
   */
  readonly kind?: "share" | "inbox";
}

/**
 * Takes a key (an item key or an inbox public key) from the fragment and removes the fragment
 * from the address bar and the current history entry (the browser's own history may keep the full
 * address, §3.5), even when the value is invalid; with `keep`, a valid key stays. Returns it for
 * `openSharedItem` or `beginSubmission`, or for `openShare` with `kind: "share"`. Never for an anchor or an invite, which aren't keys and are
 * refused (§3.5): read those from your own fragment format.
 * Throws `MALFORMED_RECORD` or `UNSUPPORTED_VERSION`; returns `null` when there is no fragment.
 */
export function takeLinkKey(options: TakeLinkKeyOptions = {}): string | null {
  const location = options.location ?? globalThis.location;
  const history = options.history ?? globalThis.history;
  const value = location.hash.startsWith("#") ? location.hash.slice(1) : location.hash;
  if (value === "") return null;
  const clear = () => history.replaceState(history.state, "", location.href.split("#")[0]);
  if (!options.keep) clear();
  try {
    if (options.kind === "share") decodeShareSecret(value);
    else if (options.kind === "inbox") decodeInboxLink(value);
    else decodeLinkKey(value);
  } catch (error) {
    if (options.keep) clear();
    throw error;
  }
  return value;
}
