/**
 * Replay of invite.v1.json (§3.5, §4.2, D-68).
 * SP-24: an invite proof verifies only for an owner's ticket over exactly those keys.
 * SP-17: unknown link prefixes are refused.
 */
import { describe, expect, it } from "vitest";
import { fromBase64url } from "../../src/encoding/base64url.js";
import { decodeInvite, encodeInvite } from "../../src/encoding/link.js";
import { inviteIssuer, memberKeysToJson, parseMemberKeys, signTicket } from "../../src/records/member-keys.js";
import { cc1 } from "../../src/suites/cc1/index.js";
import { loadVectors, tohex, unhex } from "../support/vectors.js";

interface Invites {
  teamId: string;
  owners: { accountId: string; signingPublicKey: string }[];
  invite: {
    anchor: { version: number; hash: string };
    seed: string;
    publicKey: string;
    ticketMessage: string;
    ticketSignature: string;
    boundTo: string;
    boundTicketMessage: string;
    boundTicketSignature: string;
    value: string;
  };
  records: { name: string; record: { accountId: string } & Record<string, unknown>; issuer: string | null; bound?: boolean }[];
  refused: { name: string; value: string; error: string }[];
}

const vectors = loadVectors<Invites>("invite.v1.json");
const owners = vectors.owners.map((o) => ({ accountId: o.accountId, signingPublicKey: fromBase64url(o.signingPublicKey) }));

describe("invite.v1", () => {
  const { invite } = vectors;

  it("decodes the invite value and encodes it back", () => {
    const decoded = decodeInvite(invite.value);
    expect(decoded.anchor.version).toBe(invite.anchor.version);
    expect(tohex(decoded.anchor.hash)).toBe(invite.anchor.hash);
    expect(tohex(decoded.seed)).toBe(invite.seed);
    expect(tohex(decoded.ticketSignature)).toBe(invite.ticketSignature);
    expect(encodeInvite(decoded)).toBe(invite.value);
  });

  it("derives the invite key and verifies the ticket", () => {
    const pair = cc1.signingKeyPair(unhex(invite.seed));
    expect(tohex(pair.publicKey)).toBe(invite.publicKey);
    expect(cc1.verify(owners[0]!.signingPublicKey, unhex(invite.ticketMessage), unhex(invite.ticketSignature))).toBe(true);
  });

  it("signs the ticket as the vectors do (Ed25519 is deterministic)", () => {
    // The generator's owner key: its signing seed is BLAKE2b-256 of a fixed name (generate/common.mjs).
    const seed = cc1.hash(new TextEncoder().encode("crypto-convoy vectors: invite owner signing seed"));
    const owner = cc1.signingKeyPair(seed);
    expect(tohex(owner.publicKey)).toBe(tohex(owners[0]!.signingPublicKey));
    expect(tohex(signTicket(cc1, owner.secretKey, vectors.teamId, unhex(invite.publicKey)))).toBe(invite.ticketSignature);
    expect(tohex(signTicket(cc1, owner.secretKey, vectors.teamId, unhex(invite.publicKey), invite.boundTo))).toBe(invite.boundTicketSignature);
  });

  it.each(vectors.records)("record: $name", ({ record, issuer, bound }) => {
    const parsed = parseMemberKeys(record, { teamId: vectors.teamId, accountId: record.accountId });
    const found = inviteIssuer(parsed, owners);
    expect(found?.issuer ?? null).toBe(issuer);
    if (bound !== undefined) expect(found?.bound).toBe(bound);
    expect(memberKeysToJson(parsed)).toEqual(record);
  });

  it.each(vectors.refused)("refuses $name", ({ value, error }) => {
    expect(() => decodeInvite(value)).toThrow(expect.objectContaining({ code: error }));
  });
});
