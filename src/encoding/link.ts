// Link values (§3.5): a one-character prefix naming the format, then base64url.
import { malformed, unsupported } from "../errors.js";
import { fromBase64url, toBase64url } from "./base64url.js";
import { enc, Reader, bytes, u32 } from "./canonical.js";

const PREFIX = "1";
/** Share secrets only (D-71). */
const SHARE_PREFIX = "2";
/** Hash of a post-quantum inbox public key (§15.4). */
const INBOX_HASH_PREFIX = "3";
const KEY_LENGTH = 32;
const HASH_LENGTH = 32;

/** The anchor carried by an invite link (§6.4). */
export interface Anchor {
  readonly version: number;
  readonly hash: Uint8Array;
}

function body(value: string, prefix = PREFIX): string {
  if (typeof value !== "string" || value.length === 0) throw malformed();
  if (value[0] !== prefix) throw unsupported();
  return value.slice(1);
}

export function encodeLinkKey(key: Uint8Array): string {
  if (key.length !== KEY_LENGTH) throw malformed();
  return PREFIX + toBase64url(key);
}

/** Prefix and length only; an inbox key's low-order check is the caller's (§2). */
export function decodeLinkKey(value: string): Uint8Array {
  return fromBase64url(body(value), KEY_LENGTH);
}

/** What an inbox link carries: its public key, or the hash of one too long for a link (§15.4). */
export type InboxLink = { readonly publicKey: Uint8Array } | { readonly publicKeyHash: Uint8Array };

export function encodeInboxHash(publicKeyHash: Uint8Array): string {
  if (publicKeyHash.length !== HASH_LENGTH) throw malformed();
  return INBOX_HASH_PREFIX + toBase64url(publicKeyHash);
}

/** For the inbox page only: every other reader refuses the hash form (§15.4). */
export function decodeInboxLink(value: string): InboxLink {
  if (typeof value === "string" && value[0] === INBOX_HASH_PREFIX) return { publicKeyHash: fromBase64url(body(value, INBOX_HASH_PREFIX), HASH_LENGTH) };
  return { publicKey: decodeLinkKey(value) };
}

/** The secret of one link share (§4.12). */
export function encodeShareSecret(secret: Uint8Array): string {
  if (secret.length !== KEY_LENGTH) throw malformed();
  return SHARE_PREFIX + toBase64url(secret);
}

export function decodeShareSecret(value: string): Uint8Array {
  return fromBase64url(body(value, SHARE_PREFIX), KEY_LENGTH);
}

export function encodeAnchor(anchor: Anchor): string {
  if (anchor.version < 1 || anchor.hash.length !== HASH_LENGTH) throw malformed();
  return PREFIX + toBase64url(enc(u32(anchor.version), bytes(anchor.hash)));
}

export function decodeAnchor(value: string): Anchor {
  const reader = new Reader(fromBase64url(body(value)));
  const version = reader.u32();
  const hash = reader.bytes();
  reader.end();
  if (version < 1 || hash.length !== HASH_LENGTH) throw malformed();
  return { version, hash };
}


const SEED_LENGTH = 32;
const SIGNATURE_LENGTH = 64;

/** An invite (§3.5, D-68): the current version's anchor, an invite seed and its ticket's signature. */
export interface Invite {
  readonly anchor: Anchor;
  /** A secret: whoever holds it can make an invite proof (TH-43). */
  readonly seed: Uint8Array;
  readonly ticketSignature: Uint8Array;
}

export function encodeInvite(invite: Invite): string {
  const { anchor, seed, ticketSignature } = invite;
  if (anchor.version < 1 || anchor.hash.length !== HASH_LENGTH || seed.length !== SEED_LENGTH || ticketSignature.length !== SIGNATURE_LENGTH) throw malformed();
  const encoded = enc(u32(anchor.version), bytes(anchor.hash), bytes(seed), bytes(ticketSignature));
  try {
    return PREFIX + toBase64url(encoded);
  } finally {
    // The seed is a secret: no copy of it outlives the call (review 049 I).
    encoded.fill(0);
  }
}

export function decodeInvite(value: string): Invite {
  const raw = fromBase64url(body(value));
  let seed: Uint8Array | undefined;
  try {
    const reader = new Reader(raw);
    const version = reader.u32();
    const hash = reader.bytes();
    seed = reader.bytes();
    const ticketSignature = reader.bytes();
    reader.end();
    if (version < 1 || hash.length !== HASH_LENGTH || seed.length !== SEED_LENGTH || ticketSignature.length !== SIGNATURE_LENGTH) throw malformed();
    return { anchor: { version, hash }, seed, ticketSignature };
  } catch (error) {
    seed?.fill(0);
    throw error;
  } finally {
    // The seed is a secret: the decoded buffer is zeroed; the caller owns the copy it returns (review 049 I).
    raw.fill(0);
  }
}
