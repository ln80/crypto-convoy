// Labels of protocol §1. Released names never change (§10); a new purpose is a new name.
import { enc, string, type Field } from "./canonical.js";

export const LABELS = [
  "pin-key",
  "pin-oprf",
  "recovery-key",
  "recovery-signing-key",
  "recovery-public-key",
  "account-key-wrap",
  "member-keys",
  "member-keys-recovery",
  "member-keys-hash",
  "member-keys-invite",
  "invite-ticket",
  "member-keys-wrap",
  "team-key-version",
  "team-key-link",
  "roster-seal",
  "item-key",
  "item-manifest",
  "item-part",
  "inbox-key",
  "submission",
  "submission-part",
  "part-ref",
  "share-secret",
  "share-item-key",
  "team-keys-transfer",
  "local-device-key",
  "local-account-version",
  "local-anchor",
  "local-vault-anchor",
  "member-kem",
  "member-kem-seed",
  "inbox-public-key",
] as const;

export type Label = (typeof LABELS)[number];

/** `enc(string label(name), fields…)`: every canonical payload starts with its label, in its suite's form. */
export function labelled(suite: { readonly labelPrefix: string }, name: Label, ...fields: readonly Field[]): Uint8Array {
  return enc(string(suite.labelPrefix + name), ...fields);
}
