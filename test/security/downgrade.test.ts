/**
 * SP-17: Unknown versions and algorithms are refused.
 * Threats: TH-24, TH-32.
 */
import { describe, expect, it, vi } from "vitest";
import { decodeAnchor, decodeLinkKey, decodeShareSecret } from "../../src/encoding/link.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { suiteFor } from "../../src/suites/registry.js";
import { parsers } from "../support/parsers.js";
import { sampleRecords } from "../support/records.js";

const unsupported = expect.objectContaining({ code: "UNSUPPORTED_VERSION" });
const key = "1" + Buffer.alloc(32, 9).toString("base64url");

describe("SP-17: unknown suites and link formats are refused", () => {
  it.each(["cc0", "cc2", "CC1", "", " cc1", undefined, null, 1])("refuses suite %j before any crypto", (id) => {
    expect(() => suiteFor(id)).toThrow(unsupported);
  });

  it.each(["0", "2", "9", "a", "-"])("refuses link prefix %s", (prefix) => {
    expect(() => decodeLinkKey(prefix + key.slice(1))).toThrow(unsupported);
    expect(() => decodeAnchor(prefix + key.slice(1))).toThrow(unsupported);
  });

  it.each(["0", "1", "3", "a", "-"])("refuses prefix %s as a share's secret (D-71)", (prefix) => {
    expect(() => decodeShareSecret(prefix + key.slice(1))).toThrow(unsupported);
  });
});

/** The types that may declare the post-quantum suite (§15.1). */
const POST_QUANTUM = ["member-kem", "team-key-version", "inbox", "submission"];

describe.each([cc1, cc1Xwing].map((suite) => ({ id: suite.id, suite })))("SP-17: every record type refuses unknown versions and suites before any crypto, team records in $id", ({ suite }) => {
  const sample = sampleRecords(suite);
  const parse = parsers(sample);
  const crypto = ["verify", "aeadDecrypt", "sealOpen", "hash", "keyedHash", "streamPull"] as const;
  /** Whether a call reached a primitive of either suite. */
  const watch = () => [...[cc1, cc1Xwing].flatMap((s) => crypto.map((name) => vi.spyOn(s, name))), vi.spyOn(cc1Xwing.kem!, "encapsulate"), vi.spyOn(cc1Xwing.kem!, "decapsulate")];

  for (const [type, json] of Object.entries(sample.records)) {
    const cases: [string, Record<string, unknown>][] = [
      ["v 2", { v: 2 }],
      ["v 0", { v: 0 }],
      ["suite cc2", { suite: "cc2" }],
      ["suite in another case", { suite: "CC1" }],
      ["another draft of the post-quantum suite", { suite: "cc1-xwing-draft0" }],
      ["its final id, before the freeze", { suite: "cc1-xwing" }],
    ];
    if (!POST_QUANTUM.includes(type)) cases.push(["the post-quantum suite", { suite: cc1Xwing.id }]);
    if (type === "member-kem") cases.push(["cc1", { suite: "cc1" }]);
    it.each(cases)(`${type}: refuses %s`, (_, change) => {
      const spies = watch();
      expect(() => parse[type as keyof typeof parse]({ ...json, ...change })).toThrow(unsupported);
      for (const spy of spies) expect(spy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    });
  }
});
