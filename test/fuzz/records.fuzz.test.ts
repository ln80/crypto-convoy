/**
 * SP-18: every parser refuses malformed input with a typed error, before any crypto.
 * Threats: TH-25. Bounded fuzzing; extended per parser as they are added.
 */
import { fc, test } from "@fast-check/vitest";
import { describe, expect } from "vitest";
import { fromBase64url } from "../../src/encoding/base64url.js";
import { Reader } from "../../src/encoding/canonical.js";
import { decodeAnchor, decodeInvite, decodeLinkKey, decodeShareSecret } from "../../src/encoding/link.js";
import { ConvoyError } from "../../src/errors.js";
import { decodeRequest, openTransfer } from "../../src/records/transfer.js";
import { cc1Xwing } from "../../src/suites/cc1-xwing/index.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { parsers } from "../support/parsers.js";
import { sampleRecords } from "../support/records.js";

const RUNS = { numRuns: 5_000 };

/** A parser may succeed or throw a ConvoyError; anything else is a bug. */
function onlyTypedErrors(parse: () => unknown) {
  try {
    parse();
  } catch (error) {
    expect(error).toBeInstanceOf(ConvoyError);
  }
}

describe("SP-18: decoders", () => {
  const text = fc.oneof(fc.string(), fc.string({ unit: "binary" }), fc.base64String().map((s) => "1" + s));
  test.prop([text], RUNS)("base64url", (value) => {
    onlyTypedErrors(() => fromBase64url(value));
  });
  test.prop([text], RUNS)("link key", (value) => {
    onlyTypedErrors(() => decodeLinkKey(value));
  });
  test.prop([fc.oneof(text, fc.base64String().map((s) => "2" + s))], RUNS)("share secret", (value) => {
    onlyTypedErrors(() => decodeShareSecret(value));
  });
  test.prop([text], RUNS)("anchor", (value) => {
    onlyTypedErrors(() => decodeAnchor(value));
  });
  test.prop([text], RUNS)("invite", (value) => {
    onlyTypedErrors(() => decodeInvite(value));
  });
  const receiver = cc1.generateEncryptionKeyPair();
  test.prop([text], RUNS)("transfer request", (value) => {
    onlyTypedErrors(() => decodeRequest(cc1, value));
  });
  test.prop([text], RUNS)("transfer", (value) => {
    onlyTypedErrors(() => openTransfer(cc1, receiver, { accountId: "a", teamId: "t" }, value));
  });
  test.prop([fc.uint8Array({ maxLength: 64 })], RUNS)("canonical reader", (bytes) => {
    onlyTypedErrors(() => {
      const reader = new Reader(bytes);
      reader.string();
      reader.list((r) => r.optional((o) => o.u64()), 128);
      reader.end();
    });
  });
});

describe.each([cc1, cc1Xwing].map((suite) => ({ id: suite.id, suite })))("SP-18: record parsers, team records in $id", ({ suite }) => {
  const sample = sampleRecords(suite);
  const parse = parsers(sample);
  const anyJson = fc.oneof(
    fc.constant(null),
    fc.boolean(),
    fc.integer(),
    fc.double(),
    fc.string(),
    fc.base64String(),
    fc.array(fc.jsonValue(), { maxLength: 3 }),
    fc.jsonValue(),
  );

  // The recovery and invite proofs aren't covered by the self-signature: stripping one leaves a valid record without proof (§4.2).
  const OPTIONAL: Record<string, readonly string[]> = { "member-keys": ["recoverySignature", "invite"] };

  // The invite field: any value is a typed error or a parsed record, never a crash (§4.2, D-68).
  const invitePart = fc.oneof(anyJson, fc.base64String(), fc.constant("A".repeat(43)), fc.constant("A".repeat(86)));
  const inviteField = fc.oneof(anyJson, fc.record({ publicKey: invitePart, ticketSignature: invitePart, signature: invitePart }));
  test.prop([inviteField], RUNS)("member-keys: any invite field", (invite) => {
    onlyTypedErrors(() => parse["member-keys"]({ ...sample.records["member-keys"], invite }));
  });

  for (const [type, json] of Object.entries(sample.records)) {
    const keys = Object.keys(json);
    const required = keys.filter((k) => !OPTIONAL[type]?.includes(k));
    test.prop([fc.constantFrom(...keys), anyJson], RUNS)(`${type}: one field replaced`, (key, value) => {
      onlyTypedErrors(() => parse[type as keyof typeof parse]({ ...json, [key]: value }));
    });
    test.prop([fc.constantFrom(...required)], { numRuns: required.length * 2 })(`${type}: one required field removed`, (key) => {
      const { [key]: _, ...rest } = json as Record<string, unknown>;
      expect(() => parse[type as keyof typeof parse](rest)).toThrow(ConvoyError);
    });
    test.prop([fc.jsonValue()], RUNS)(`${type}: arbitrary JSON`, (value) => {
      onlyTypedErrors(() => parse[type as keyof typeof parse](value));
    });
  }
});
