import { unsupported } from "../errors.js";
import { cc1Xwing } from "./cc1-xwing/index.js";
import { cc1 } from "./cc1/index.js";
import { loadSodium } from "./cc1/sodium.js";
import type { Suite } from "./suite.js";

const SUITES: ReadonlyMap<string, Suite> = new Map([cc1, cc1Xwing].map((suite) => [suite.id, suite]));

/** What a team switches to with `postQuantum` (§15.3). */
export const POST_QUANTUM_SUITE: Suite = cc1Xwing;

/** The suite of everything written, but for the records §15 names (§10, §15.1). */
export const CURRENT_SUITE: Suite = cc1;

/** Readers use the suite a record declares; unknown ids fail before any crypto (SP-17). */
export function suiteFor(id: unknown): Suite {
  const suite = typeof id === "string" ? SUITES.get(id) : undefined;
  if (!suite) throw unsupported();
  return suite;
}

/** Loads every suite's primitives. Awaited once by the public entry points. */
export function ready(): Promise<void> {
  return loadSodium();
}
