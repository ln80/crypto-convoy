// A zeroed key or secret never reaches a record or a "not mine" decision (plan 040).
import { wipedKey } from "../errors.js";
import type { Suite } from "../suites/suite.js";

/**
 * Throws a plain `Error` when any value is all zeros: wiped (zeroed in place) while this call still
 * held it. Every value checked comes from inside the library, so a zero is a bug, not an input.
 */
export function assertLive(suite: Suite, ...values: readonly Uint8Array[]): void {
  for (const value of values) if (suite.isZero(value)) throw wipedKey();
}
