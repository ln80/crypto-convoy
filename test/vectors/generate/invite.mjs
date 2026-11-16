// invite.v1.json: invites and invite proofs (§3.5, §4.2, D-68).
import { account, b64u, encode, fixed, hex, label, sodium, writeVectors } from "./common.mjs";

const teamId = "team-invite";
const owner = account("invite owner");
const otherOwner = account("invite other owner");
const member = account("invite member");
const owners = [owner, otherOwner].map((o) => ({ accountId: o.accountId, signingPublicKey: b64u(o.signingPublicKey) }));

const inviteSeed = fixed("invite seed", 32);
const invite = sodium.crypto_sign_seed_keypair(inviteSeed);
// An unbound ticket (optional invitee absent), and one bound to dana's account (D-68, review 052 B).
const ticketMessage = encode([label("invite-ticket"), ["string", teamId], ["bytes", hex(invite.publicKey)], ["u8", 0]]);
const boundTicketMessage = encode([label("invite-ticket"), ["string", teamId], ["bytes", hex(invite.publicKey)], ["u8", 1], ["string", "dana"]]);
const boundTicket = sodium.crypto_sign_detached(boundTicketMessage, owner.signingSecretKey);
const ticketSignature = sodium.crypto_sign_detached(ticketMessage, owner.signingSecretKey);
const memberTicket = sodium.crypto_sign_detached(ticketMessage, member.signingSecretKey);
const anchor = { version: 3, hash: fixed("invite anchor hash", 32) };

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const bytesField = (b) => Buffer.concat([u32(b.length), Buffer.from(b)]);
const inviteBody = (version, hash, seed, signature) => Buffer.concat([u32(version), bytesField(hash), bytesField(seed), bytesField(signature)]);
const value = "1" + b64u(inviteBody(anchor.version, anchor.hash, inviteSeed, ticketSignature));

// A joiner's member keys, signed by the invite key (§4.2).
function joiner(name, version, createdAt) {
  const signing = sodium.crypto_sign_seed_keypair(fixed(`${name} signing seed`, 32));
  const encryptionPublicKey = sodium.crypto_scalarmult_base(fixed(`${name} encryption secret`, 32));
  const recoveryPublicKey = sodium.crypto_sign_seed_keypair(fixed(`${name} recovery seed`, 32)).publicKey;
  const keysPayload = [
    ["string", teamId],
    ["string", name],
    ["u32", version],
    ["bytes", hex(signing.publicKey)],
    ["bytes", hex(encryptionPublicKey)],
    ["bytes", hex(recoveryPublicKey)],
  ];
  const signature = sodium.crypto_sign_detached(encode([label("member-keys"), ...keysPayload, ["u64", createdAt]]), signing.privateKey);
  const proofMessage = encode([label("member-keys-invite"), ...keysPayload]);
  return {
    record: {
      v: 1,
      suite: "cc1",
      type: "member-keys",
      teamId,
      accountId: name,
      memberKeysVersion: version,
      signingPublicKey: b64u(signing.publicKey),
      encryptionPublicKey: b64u(encryptionPublicKey),
      recoveryPublicKey: b64u(recoveryPublicKey),
      createdAt,
      signature: b64u(signature),
    },
    proofMessage,
    proof: sodium.crypto_sign_detached(proofMessage, invite.privateKey),
  };
}

const dana = joiner("dana", 1, 1700000000);
const erin = joiner("erin", 1, 1700000100);
const withInvite = (j, inviteField) => ({ ...j.record, invite: inviteField });
const field = (proof, ticket = ticketSignature) => ({ publicKey: b64u(invite.publicKey), ticketSignature: b64u(ticket), signature: b64u(proof) });

const records = [
  { name: "proven join", record: withInvite(dana, field(dana.proof)), proofMessage: hex(dana.proofMessage), issuer: owner.accountId, bound: false },
  { name: "proven join, ticket bound to this account", record: withInvite(dana, field(dana.proof, boundTicket)), issuer: owner.accountId, bound: true },
  { name: "ticket bound to another account", record: withInvite(erin, field(erin.proof, boundTicket)), issuer: null },
  { name: "no invite field", record: dana.record, issuer: null },
  { name: "proof copied onto another account's keys", record: withInvite(erin, field(dana.proof)), issuer: null },
  { name: "ticket signed by a member who isn't an owner", record: withInvite(dana, field(dana.proof, memberTicket)), issuer: null },
  { name: "ticket of another invite key", record: withInvite(dana, { ...field(dana.proof), publicKey: b64u(member.signingPublicKey) }), issuer: null },
];

const key = (seed) => b64u(seed);
const refused = [
  { name: "prefix 2", value: "2" + value.slice(1), error: "UNSUPPORTED_VERSION" },
  { name: "empty", value: "", error: "MALFORMED_RECORD" },
  { name: "version 0", value: "1" + b64u(inviteBody(0, anchor.hash, inviteSeed, ticketSignature)), error: "MALFORMED_RECORD" },
  { name: "seed of 31 bytes", value: "1" + b64u(inviteBody(anchor.version, anchor.hash, inviteSeed.subarray(0, 31), ticketSignature)), error: "MALFORMED_RECORD" },
  { name: "signature of 63 bytes", value: "1" + b64u(inviteBody(anchor.version, anchor.hash, inviteSeed, ticketSignature.subarray(0, 63))), error: "MALFORMED_RECORD" },
  { name: "hash of 31 bytes", value: "1" + b64u(inviteBody(anchor.version, anchor.hash.subarray(0, 31), inviteSeed, ticketSignature)), error: "MALFORMED_RECORD" },
  { name: "trailing byte", value: "1" + b64u(Buffer.concat([inviteBody(anchor.version, anchor.hash, inviteSeed, ticketSignature), Buffer.from([0])])), error: "MALFORMED_RECORD" },
  { name: "a bare anchor", value: "1" + b64u(Buffer.concat([u32(anchor.version), bytesField(anchor.hash)])), error: "MALFORMED_RECORD" },
  { name: "a link key", value: "1" + key(inviteSeed), error: "MALFORMED_RECORD" },
];

writeVectors("invite.v1.json", {
  file: "invite.v1",
  covers: "Protocol §3.5 invites, §4.2 invite proofs (D-68)",
  teamId,
  owners,
  invite: {
    anchor: { version: anchor.version, hash: hex(anchor.hash) },
    seed: hex(inviteSeed),
    publicKey: hex(invite.publicKey),
    ticketMessage: hex(ticketMessage),
    ticketSignature: hex(ticketSignature),
    boundTo: "dana",
    boundTicketMessage: hex(boundTicketMessage),
    boundTicketSignature: hex(boundTicket),
    value,
  },
  records,
  refused,
});
