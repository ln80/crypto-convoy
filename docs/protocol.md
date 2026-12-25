# Protocol

> Status: draft, under review. Protocol version 1, suite `cc1`.

## Role

Answers: **how does the cryptographic system work?**

Specifies algorithms, encodings, records and operations precisely enough that a compatible implementation can be written in another language from this document and the test vectors alone. [key-hierarchy.md](key-hierarchy.md) explains *why* each key exists; this document says *exactly how* it is used. Terms are defined in [scope.md](scope.md#vocabulary).

## Audience

Cryptography implementers, protocol reviewers, external contributors.

## Contents

1. [Conventions](#1-conventions)
2. [Algorithm suite `cc1`](#2-algorithm-suite-cc1)
3. [Building blocks](#3-building-blocks)
4. [Records](#4-records)
5. [Account operations](#5-account-operations)
6. [Team operations](#6-team-operations)
7. [Content operations](#7-content-operations)
8. [Verification order](#8-verification-order)
9. [Team access states and errors](#9-team-access-states-and-errors)
10. [Versioning](#10-versioning)
11. [Server rules per record](#11-server-rules-per-record)
12. [API shape (informative)](#12-api-shape-informative)
13. [Test vectors](#13-test-vectors)
14. [Open points](#14-open-points)
15. [Post-quantum suite `cc1-xwing` (draft)](#15-post-quantum-suite-cc1-xwing-draft)

---

## 1. Conventions

How values are written down, so two implementations produce the same bytes.

### Identifiers

| Id | Chosen by | Form |
| --- | --- | --- |
| `accountId`, `teamId`, `itemId`, `shareId`, `inboxId`, `submissionId` | The integration | Opaque UTF-8 string, 1–128 bytes, no NUL. Unique in its scope (`itemId` and `inboxId` within a team, `shareId` within an item, `submissionId` within an inbox). It may be assigned by the integration's server after the first part is encrypted: ids are bound when a draft is sealed (D-26). Writers check an id as readers do, before anything is built: an invalid one is `MALFORMED_RECORD` and writes nothing (review 049 E). |
| `deviceId` | The library, at registration | 16 random bytes, base64url without padding. |
| Part `index` | The library | Position of a part in its item or submission, from 0. |

The library never interprets an id; it only binds ids into signatures and associated data so a record can't be moved.

### Canonical encoding

Every value that is signed, hashed or used as associated data is first encoded with this canonical binary encoding. It has no optional whitespace, no field names and no reordering, so the same input always gives the same bytes.

| Type | Encoding |
| --- | --- |
| `u8` | 1 byte. |
| `u32` | 4 bytes, big-endian. |
| `u64` | 8 bytes, big-endian. |
| `bytes` | `u32` length, then the raw bytes. |
| `string` | `bytes` of its UTF-8 encoding. |
| `list<T>` | `u32` count, then each element encoded as `T`. |
| `optional<T>` | `u8 0` if absent; `u8 1` then `T` if present. |

`enc(a, b, c, …)` means the concatenation of each field's encoding, in order.

Every canonical payload starts with a **label**, a `string` naming its purpose. Labels keep a value made for one purpose from being accepted for another (domain separation).

Labels are written in this document by their short name, for example `"account-key-wrap"`. The bytes actually encoded are always the full label:

> `label(name)` = `"crypto-convoy/v1/"` followed by `name`, for example `crypto-convoy/v1/account-key-wrap`.

Every `wrap`, `seal`, `sign`, `stream` and key derivation below encodes `string label(name)` as its first field. There are no other forms.

| Short name | Used for |
| --- | --- |
| `pin-key` | Combining the Argon2id and OPRF outputs |
| `pin-oprf` | The public info of a PIN evaluation, naming the account (§5.1) |
| `recovery-key` | Deriving the recovery key |
| `recovery-signing-key` | Deriving the recovery signing key's seed (§5.2) |
| `recovery-public-key` | Wrapping the recovery public key under the account key (§4.1) |
| `account-key-wrap` | Wrapping the account key for an unlock method |
| `member-keys` | Self-signature of a member keys record |
| `member-keys-recovery` | Optional signature by the recovery key over a member's new keys (§4.2) |
| `member-keys-hash` | Hashing a member's public keys, as rosters pin them (§4.2) |
| `member-keys-invite` | Signature by an invite key over a joiner's first keys (§4.2, D-68) |
| `invite-ticket` | An owner's signature over an invite public key (§3.5, D-68) |
| `member-keys-wrap` | Wrapping a member keys bundle |
| `team-key-version` | Signing a team key version record (with its owner list) |
| `team-key-link` | Wrapping version n−1 under version n |
| `roster-seal` | Context inside a roster entry's sealed box (§4.5) |
| `item-key` | Wrapping an item key |
| `item-manifest` | Encrypting an item's manifest |
| `item-part` | Associated data of an item part's stream |
| `inbox-key` | Wrapping an inbox private key |
| `submission` | Context inside a submission envelope |
| `submission-part` | Associated data of a submission part's stream |
| `part-ref` | Deriving the part reference key (§3.9) |
| `share-secret` | Deriving a share's secret (§4.12) |
| `share-item-key` | Wrapping an item key under a share's secret (§4.12) |
| `team-keys-transfer` | Context inside a sealed team key transfer (§3.8) |
| `local-device-key` | Browser adapter: associated data of a stored device key (§3.7) |
| `local-account-version` | Browser adapter: associated data of the stored account key version (§3.7) |
| `local-anchor` | Browser adapter: associated data of a stored team anchor (§3.7) |
| `local-vault-anchor` | Browser adapter: associated data of the vault's own anchor for a team (§3.7, D-54) |
| `member-kem` | Draft (§15.2): signature of a member's X-Wing public key |
| `member-kem-seed` | Draft (§15.2): deriving a member's X-Wing secret key |
| `inbox-public-key` | Draft (§15.4): hash of an inbox public key, carried in its link |

### Records on the wire

Records are JSON objects. Every record has:

- `v`: the record format version (1 here);
- `suite`: the algorithm suite (`"cc1"`);
- `type`: the record type.

Byte values are base64url **without** padding, everywhere: in records and in links. There is one encoding. Integers are JSON numbers (all fit in 53 bits). Item and submission parts are raw binary, not JSON.

Values carried in links (a share secret, an item key, an inbox public key, an anchor, an invite) use the same encoding, after a one-character version prefix (§3.5).

Timestamps (`createdAt`) are Unix seconds from the writer's `Clock`. They are informative: authenticated where listed, so the server can't change them, but the writer chooses them freely. They are never used for a security decision, and an integration must not present them as a trusted time, for example as proof of when a submission was sent (TH-35).

---

## 2. Algorithm suite `cc1`

The fixed set of primitives used by every v1 record. All come from libsodium, except the OPRF (`@noble/curves`) and BIP-39 (`@scure/bip39`).

| Purpose | Primitive | Sizes |
| --- | --- | --- |
| Symmetric wrap | XChaCha20-Poly1305-IETF (`crypto_aead_xchacha20poly1305_ietf`) | key 32, nonce 24 (random), tag 16 |
| Seal to a public key | `crypto_box_seal` (X25519 + XSalsa20-Poly1305) | public key 32, overhead 48 |
| Signature | Ed25519 (`crypto_sign_detached`) | public key 32, seed 32, signature 64 |
| Hash | BLAKE2b-256 (`crypto_generichash`, 32-byte output; keyed where stated) | 32 |
| Content stream | `crypto_secretstream_xchacha20poly1305` | key 32, header 24, 17 bytes per chunk, 4 MiB (4,194,304 bytes) of plaintext per chunk |
| PIN hashing | Argon2id v1.3 (`crypto_pwhash`, `ALG_ARGON2ID13`) | salt 16, output 32 |
| PIN hardening | POPRF, RFC 9497, ciphersuite ristretto255-SHA512, partially oblivious mode (D-53) | public key 32, proof 64, output 64 |
| Recovery phrase | BIP-39, English word list, 128-bit entropy (12 words), seed by PBKDF2-HMAC-SHA512, 2048 rounds, empty passphrase | seed 64 |

Two rules every implementation must apply identically, because the team key chain depends on every client accepting exactly the same records:

- **Strict Ed25519 verification** (RFC 8032 with libsodium's checks). Before the signature equation, in this order:
  1. the public key is 32 bytes and the signature 64 bytes;
  2. `S` (the last 32 bytes of the signature, little-endian) is canonical: S < L, where L = 2^252 + 27742317777372353535851937790883648493;
  3. the public key is a valid point: a canonical encoding (y < p, p = 2^255 − 19), on the curve, of the prime-order subgroup, and not of small order (libsodium's `crypto_core_ed25519_is_valid_point`);
  4. `R` (the first 32 bytes) is not in the **small-order list** below.

  Some libraries (for example Go's `crypto/ed25519`) don't make all these checks by default; they must be added. The same public key check applies to every signing public key a record carries (`MALFORMED_RECORD` otherwise).
- **No low-order X25519 keys:** a published encryption public key or inbox public key in the **low-order list** below is refused (`MALFORMED_RECORD`). Non-canonical encodings (u ≥ p) are accepted, as libsodium does; they are pinned by the keys hash and signed, so none can be swapped for another (review 052 D). Sealing to one would give a shared secret known to anyone; libsodium already refuses it, and other implementations must too.

Both lists are compared with bit 255 (the top bit of the last byte) cleared, so each entry also covers its variant with that bit set. Values in hexadecimal, as encoded (little-endian):

| Ed25519 small-order list (`R`) | X25519 low-order list |
| --- | --- |
| `0000000000000000000000000000000000000000000000000000000000000000` | `0000000000000000000000000000000000000000000000000000000000000000` |
| `0100000000000000000000000000000000000000000000000000000000000000` | `0100000000000000000000000000000000000000000000000000000000000000` |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` | `e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800` |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` | `5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157` |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p − 1) | `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p − 1) |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p) | `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p) |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p + 1) | `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (p + 1) |

### Bounds the client enforces

The client checks these before any work, so a server can't weaken the PIN hashing or make the client run out of memory. The Argon2id values are integration settings (D-17), which can never go below the library's hard floor; the others are fixed by the protocol (D-18).

| Value | Writers use | Readers accept | Hard floor (library) |
| --- | --- | --- | --- |
| Argon2id `opslimit` | 3 (setting) | from the setting's minimum (default 3) to 10 | 2 |
| Argon2id `memlimit` | 256 MiB (setting) | from the setting's minimum (default 256 MiB) to 1 GiB | 64 MiB |
| Owners in a team key version | — | 1–64 | — |
| Accounts in a team key version's roster | — | 1–1,000 | — |
| A team key version record's JSON | at most 384 KiB (393,216 bytes) | — | — |
| Member key bundles in a transfer | — | 1–64 | — |
| Parts in an item or submission | — | 1–128 | — |
| Id length | — | 1–128 bytes | — |
| `meta` per part | — | 0–4096 bytes | — |

---

## 3. Building blocks

Six constructions used everywhere. Each record and operation below is defined in terms of them.

### 3.1 `wrap` and `unwrap`

Encrypts a short secret (a key) under a symmetric key, bound to its context.

`wrap(key, name, context…, plaintext)`:

1. `nonce` = 24 random bytes.
2. `ad` = `enc(string label(name), context…)`.
3. `ciphertext` = XChaCha20-Poly1305-IETF encrypt(`plaintext`, `ad`, `nonce`, `key`).
4. Output `{ nonce, ciphertext }`.

`unwrap` checks that `nonce` is 24 bytes and `ciphertext` at least 16 bytes, rebuilds `ad`, and decrypts. Any failure is `DECRYPTION_FAILED`. How `ad` is rebuilt:

- **Ids and versions** (team, item, inbox, account, version numbers) come from what the caller expects: the record it asked for. They're never taken from the record alone, so a record moved elsewhere fails.
- **Informative fields** (`createdAt`, `createdBy`, `kdf`) come from the record itself. The decryption authenticates them: if the server changed one, it fails.

### 3.2 `seal` and `open`

Encrypts to someone's public key, bound to its context. The sender is anonymous.

`seal(publicKey, name, context…, body)` = `crypto_box_seal(enc(string label(name), context…, bytes body), publicKey)`.

`seal` refuses a low-order public key (§2). `open` runs `crypto_box_seal_open`, then parses the result. The label and every context field must equal the expected values (ids and versions, as in §3.1), and nothing may follow `body`. Any failure is `DECRYPTION_FAILED`. `crypto_box_seal` has no associated data input, which is why the context travels inside the box.

### 3.3 `sign` and `verify`

`sign(signingKey, name, fields…)` = Ed25519 detached signature over `enc(string label(name), fields…)`.

`verify` checks key and signature lengths first, then verifies strictly (§2). Any failure is `TRUST_FAILURE` (reason `bad_signature`).

### 3.4 `stream`

Encrypts content of any size in chunks, bound to its context.

`stream(key, name, context…, plaintext)`:

1. `ad` = `enc(string label(name), context…)`.
2. Initialise secretstream with `key`; it outputs a 24-byte `header`.
3. Split `plaintext` into chunks of 4 MiB. Every chunk except the last is exactly 4 MiB and is pushed with tag `MESSAGE`; the last chunk (0 to 4 MiB) is pushed with tag `FINAL`. The number of chunks is ⌈length / 4 MiB⌉, at least 1: an empty plaintext is one empty `FINAL` chunk, and a plaintext of exactly k × 4 MiB is k full chunks, the last one `FINAL` (no empty chunk after it).
4. Every chunk is pushed with the same `ad`.
5. Output `header ‖ chunk₀ ‖ chunk₁ ‖ …`.

The reader pulls chunks of 4 MiB + 17 bytes and fails with `DECRYPTION_FAILED` if:

- a chunk fails to authenticate;
- a `FINAL` tag appears before the end;
- the data ends without a `FINAL` tag;
- an empty `FINAL` chunk follows a full one: a plaintext has one encoding (step 3, review 052 D);
- a non-final chunk is short;
- any tag other than `MESSAGE` or `FINAL` appears.

The **default API is buffered**: it returns the plaintext only after the `FINAL` chunk and every check of §8 have passed. It refuses with `MALFORMED_RECORD`, before downloading, any part whose `ciphertextSize` in the manifest exceeds `maxBufferedSize`, an integration setting, so a sender or member can't exhaust the reader's memory with an oversized part (TH-25). A **streaming API is opt-in**, for content too large to hold in memory: it delivers only authenticated chunks and ends with an error if the content is incomplete. A chunk is authenticated by the content key, which whoever opens an item's share link learns: a link holder, with whoever serves the ciphertext, can feed every chunk but the last, and only the end of the stream checks the ciphertext hash the key record lists (TH-23). Consumers of the streaming API must discard what they received when it does, for example by writing to a temporary file and keeping it only on success (SP-18).

The **ciphertext hash** of a stream is BLAKE2b-256 of its full output, header included.

### 3.5 Link values

Every value the library puts in a link starts with a one-character **prefix** naming its format, so a later format can never be confused with an earlier one. Each reader accepts one prefix and refuses any other with `UNSUPPORTED_VERSION` (SP-17). A prefix is never given a second meaning:

| Prefix | Values |
| --- | --- |
| `1` | Item keys, inbox public keys, anchors, invites, transfer requests and transfers (§3.8) |
| `2` | Share secrets (D-71) |

- `encodeLinkKey(32 bytes)` = `"1"` followed by the key in base64url without padding (44 characters). Used for item keys (the older form of §7.3) and inbox public keys (§7.4).
- `decodeLinkKey` accepts only `"1"` followed by input that decodes to exactly 32 bytes, and for an inbox public key, not a low-order point (§2); anything else is `MALFORMED_RECORD`.
- `encodeShareSecret(32 bytes)` = `"2"` followed by the secret in base64url without padding (44 characters). `decodeShareSecret` accepts only `"2"` followed by input that decodes to exactly 32 bytes; anything else after the prefix is `MALFORMED_RECORD`.
- `encodeAnchor(version, recordHash)` = `"1"` followed by `enc(u32 version, bytes recordHash)` in base64url without padding. An **anchor** lets a client start from a chain position it received outside the server: an owner's repair anchor (§6.8), or the one an invite carries. `decodeAnchor` accepts only `"1"` followed by exactly that encoding, with a 32-byte hash and a version ≥ 1.
- `encodeInvite(version, recordHash, inviteSeed, ticketSignature)` = `"1"` followed by `enc(u32 version, bytes recordHash, bytes inviteSeed, bytes ticketSignature)` in base64url without padding (about 200 characters): an **invite** (§6.4, D-68), the current version's anchor, a 32-byte invite seed and the 64-byte signature of the invite's ticket. `ticketSignature = sign(ownerSigningKey, "invite-ticket", teamId, bytes invitePublicKey, optional<string> invitee)`, where the invite key pair is the Ed25519 key pair of the seed and `invitee` is the account the invite is for, when the owner names one (review 052 B); the invite value doesn't carry it: the joiner's own account is checked against it. `decodeInvite` accepts only `"1"` followed by exactly that encoding, with those lengths and a version ≥ 1. The seed is a secret: it lets its holder make an invite proof (TH-43).

A reader is told which kind it reads. Anchors and invites have their own lengths, so neither is accepted as the other or as a key; item keys, inbox public keys and transfer requests (§3.8) share one layout, and only the caller tells them apart. The page's **route** decides which kind it reads, never the value's prefix: whoever writes the link would choose the path (review 089 F). Any other prefix is `UNSUPPORTED_VERSION`; anything else that doesn't decode is `MALFORMED_RECORD`.

The integration places these values in the URL fragment (after `#`), which browsers don't send to servers. A server can still write a fragment: a redirect whose `Location` carries one replaces the link's. A link that must not depend on the server reaches the page that uses it without a redirect the server answers (TH-04, TH-21).

In a browser, `takeLinkKey()` (from `@ln80/crypto-convoy/browser`) reads a key from the fragment (an item key or an inbox public key, never an anchor or an invite), decodes it, and removes it from the address bar and the current session-history entry (`history.replaceState`), so later scripts on the page don't read it there. With `{ keep: true }`, a valid key stays in the address so the page survives a reload; it then stays readable by the page's scripts, visible on screen, and part of any address the user copies, for as long as the page is open (D-22). An invalid value is removed either way. `takeLinkKey({ kind: "share" })` reads a share secret instead, and only that; without `kind`, a share secret is refused and removed, as any unknown prefix. The browser may already have recorded the full address, fragment included, in its history, where history sync and extensions can read it (D-22, review 057 D). The integration reads anchors and invites from its own fragment format, and clears them the same way.

### 3.6 Random values

Every key, nonce, id and salt comes from libsodium's `randombytes_buf`. There is no other source of randomness. This includes the two values drawn outside libsodium's own functions: the OPRF blinding scalar (the random generator handed to `Blind`, §5.1; the server's proof nonce is the integration's, from a CSPRNG) and the 16 bytes of BIP-39 entropy behind a recovery phrase (§5.2).

### 3.7 Local storage (browser adapter)

The browser adapter (`@ln80/crypto-convoy/browser`, D-08) keeps `LocalKeyStore` values in IndexedDB, encrypted with AES-256-GCM under a **local wrapping key**: a non-extractable WebCrypto key, generated once per browser profile and stored by structured clone, so no script can read its bytes. It doesn't protect the profile's files: browsers keep the key's bytes there, so whoever copies the profile (A7, a backup) can open the store, the device key included (review 057 D). This is the only primitive not taken from the `cc1` suite: only WebCrypto can make a key non-extractable. The format is local to one device and never sent to a server. The adapter serializes each advancing write per value with Web Locks (`navigator.locks`, available wherever WebCrypto is), so every tab and worker of the profile shares the one-step compare and write (§12); without Web Locks, writes are serialized within one context only.

Each value is stored as `iv (12 random bytes) ‖ AES-GCM(value, ad)`:

| Value | `ad` | Plaintext |
| --- | --- | --- |
| Device key | `enc(string label("local-device-key"), accountId)` | `enc(string deviceId, bytes deviceKey)` |
| Highest account key version seen | `enc(string label("local-account-version"), accountId)` | `enc(u32 accountKeyVersion)` |
| Team anchor | `enc(string label("local-anchor"), accountId, teamId)` | `enc(u32 version, bytes recordHash)` |
| The vault's anchor for a team | `enc(string label("local-vault-anchor"), accountId, teamId)` | `enc(u32 version, bytes recordHash)` |

A value that fails to decrypt is an error, never silently discarded: discarding an anchor would send the device back to first-contact trust (SP-07).

### 3.8 Moving a team's keys between contexts

When the account vault and a team session run in separate contexts (D-29), one team's member keys move from the first to the second sealed to a receiver. A transfer is never stored.

1. **Receiver.** The receiving context creates a receiver for an expected `accountId` and `teamId`: an X25519 key pair from `randombytes_buf`, kept in memory. The **transfer request** is `"1"` followed by its public key in base64url without padding, as a link value (§3.5).
2. **Export.** The vault opens the account's member keys bundles for the team and verifies the chain from its roots (§5.8; `TRUST_FAILURE` otherwise, D-54) and returns the **transfer**: `"1"` followed by `seal(receiverPublicKey, "team-keys-transfer", accountId, teamId, body)` in base64url without padding, where `body` = `enc(list<u32 memberKeysVersion, bytes signingSeed, bytes encryptionSecretKey, u32 floorVersion, bytes floorHash>)`, newest `memberKeysVersion` first, 1–64 entries; the floor is the tip of the chain the vault verified at this export, required in every entry (D-66): at or above every bundle's anchor floor (§4.3), and sent even when the store refused the wrap's new floor, so a server can't send the receiver below what the vault saw (review 055 A). The vault refuses a request that isn't a valid link value or carries a low-order key (§2), with `MALFORMED_RECORD`.
3. **Open.** The receiver checks the prefix (else `UNSUPPORTED_VERSION`), opens the box with the expected `accountId` and `teamId` (§3.2; any failure, including a second use, is `DECRYPTION_FAILED`), then wipes its secret key: a receiver opens one transfer. It refuses a list that doesn't decode (an entry in the layout before D-66 included), out of order, with a key of the wrong size or a floor hash that isn't 32 bytes (`MALFORMED_RECORD`), and checks each bundle against the published `member-keys` record of its version (§4.3), else `TRUST_FAILURE` (`key_mismatch`).
4. **Anchor.** The session starts from the receiving context's own anchors, with the newest bundle's floor, as in the vault's context (§6.1 step 1, D-50).

Which context may ask for which team, and the channel the two values travel on, are the integration's (D-29). `seal` doesn't authenticate its sender: whoever sees the request can seal keys of their own to it, so the channel must be one the server can't write (TH-49).

### 3.9 Part references

A keyed reference for a part's plaintext, which the integration may send to its server, for example to deduplicate or to name an attachment (D-28).

- `refKey` = keyed BLAKE2b-256(key = `contentKey`, message = `enc(string label("part-ref"))`), where `contentKey` is the item key or the submission's content key.
- `partRef(content)` = keyed BLAKE2b-256(key = `refKey`, message = `content`), in base64url without padding. The content is hashed as is, incrementally for a stream: the derived key separates this use from every other.

A reference is never stored by the library and never checked by readers: it's a convenience for the integration (SP-21).

---

## 4. Records

Each record lists its fields, how it is protected, and what a reader checks. Key records live in the key store behind `RecordStore`; item parts and submissions are content, which the integration stores (D-25). "Context" means the values bound into associated data or a signature. Field names follow one convention: a `wrap` output is called `wrapped…`, a `seal` output `sealed…`.

### Catalogue

| Record | Written by | Read by | Protected by | Server rule (§11) |
| --- | --- | --- | --- | --- |
| `account-key-wrap` | The account | The account | `wrap` under a PIN, recovery or device key | Write-once; archived on revoke, replace, retire (D-39) |
| `member-keys` | The member | Team members | Self-signature | Write-once; by its account; consecutive versions (D-43) |
| `member-keys-wrap` | The account | The account | `wrap` under the account key | Write-once; archived when deleted or retired (D-42) |
| `team-key-version` | An owner | Team members | Owner signature, hash chain, `wrap` link, `seal` per roster entry | Write-once; current + 1 |
| `item` | A member | Members, link holders | `wrap` under the team key and the item key | Write-once; current version only |
| Item part (content) | A member | Members, link holders | `stream` under the item key | Stored by the integration (D-25) |
| `share` (content) | A member | Link holders | `wrap` under the share's secret | Stored by the integration (D-25, D-71) |
| `inbox` | A member | Members | `wrap` under the team key | Write-once; current version only |
| `submission` and its parts (content) | An outside sender | Members | `seal` to the inbox key, `stream` | Stored by the integration (D-25) |

### 4.1 `account-key-wrap`

The account key, wrapped for one unlock method.

| Field | Type |
| --- | --- |
| `accountId` | string |
| `accountKeyVersion` | integer ≥ 1 |
| `method` | `"pin"`, `"recovery"` or `"device"` |
| `deviceId` | present only for `device` |
| `kdf` | present only for `pin`: `{ salt, opslimit, memlimit, oprfKeyId }` |
| `wrappedAccountKey` | `wrap` output |
| `wrappedRecoveryPublicKey` | present only for `recovery`: `wrap` output |

Protection: `wrappedAccountKey = wrap(methodKey, "account-key-wrap", accountId, u32 accountKeyVersion, string method, optional<string> deviceId, kdfFields, accountKey)`. For `pin`, `kdfFields` = `bytes salt, u64 opslimit, u64 memlimit, u32 oprfKeyId`; for the others it is empty. `methodKey` is the `pinKey`, `recoveryKey` or `deviceKey`.

For `recovery`, `wrappedRecoveryPublicKey = wrap(accountKey, "recovery-public-key", accountId, u32 accountKeyVersion, recoveryPublicKey)`: the recovery signing key's public half (§5.2), which a vault opened by the PIN or a device reads authenticated, without the phrase. A recovery wrap without it is `MALFORMED_RECORD`.

Reader checks: `kdf` within bounds (§2); `accountKeyVersion` not lower than the highest the device has seen (SP-07); the opened key is 32 bytes. For PIN and recovery, a failed `unwrap` is reported as `WRONG_CREDENTIAL`. `wrappedRecoveryPublicKey` opens with the account key to 32 bytes, a valid Ed25519 public key (§2), else `DECRYPTION_FAILED` or `MALFORMED_RECORD`.

The vault reads the PIN wrap, the recovery wrap and this device's wrap by their identity. One that doesn't parse, or fails its shape or context checks at a known `v` and suite, or, for this device's wrap, doesn't open under its `deviceKey`, is present but unreadable: that method reads as set up, unlocking with it fails (`WRONG_CREDENTIAL`, or `DEVICE_NOT_REGISTERED` for a device), `warnings()` reports it, and the operation that writes that method replaces it without reading it, or registers this device again (D-58).

Whoever holds the account key can rewrite `wrappedRecoveryPublicKey` alone, and the server can replay an earlier one of the same version, which gives nothing a holder of the old phrase doesn't already have with it (TH-36); so the vault reads it only when it isn't given the phrase. Given the current phrase, it checks it by opening `wrappedAccountKey`, uses the key derived from the phrase, and reports a stored key that differs, or can't be read, (`recovery-key-mismatch`) without refusing (D-56).

The server also tells the client which `accountKeyVersion` is current. The client never trusts a lower one than it has seen. A device with no stored state has seen none: a malicious server that kept a retired version's wraps can make it adopt that version, which the user's PIN still opens. That residual is accepted (TH-05, SP-19).

### 4.2 `member-keys`

A member's public keys for one team. Public.

| Field | Type |
| --- | --- |
| `teamId`, `accountId` | string |
| `memberKeysVersion` | integer ≥ 1, increases on each re-key |
| `signingPublicKey`, `encryptionPublicKey` | 32 bytes each |
| `recoveryPublicKey` | 32 bytes: the account's recovery signing key (§5.2) |
| `createdAt` | integer |
| `signature` | 64 bytes |
| `recoverySignature` | 64 bytes, optional: only on a re-key, when the user entered the recovery phrase |
| `invite` | optional: only on a join with an invite (§6.4, D-68): `{ publicKey, ticketSignature, signature }`, 32, 64 and 64 bytes |

Protection: `signature = sign(memberSigningKey, "member-keys", teamId, accountId, u32 memberKeysVersion, bytes signingPublicKey, bytes encryptionPublicKey, bytes recoveryPublicKey, u64 createdAt)`.

The **keys hash**, which rosters pin, is `keysHash = BLAKE2b-256(enc(string label("member-keys-hash"), teamId, accountId, u32 memberKeysVersion, bytes signingPublicKey, bytes encryptionPublicKey, bytes recoveryPublicKey))`.

The proof on a re-key: `recoverySignature = sign(recoverySigningKey, "member-keys-recovery", keysPayload)`, where `keysPayload = enc(teamId, accountId, u32 memberKeysVersion, bytes signingPublicKey, bytes encryptionPublicKey, bytes recoveryPublicKey)`, by a recovery signing key (D-33).

The proof on a join (D-68): `invite.publicKey` is the invite public key (§3.5), `invite.ticketSignature` the ticket's signature from the invite, and `invite.signature = sign(inviteSecretKey, "member-keys-invite", keysPayload)`. Neither the self-signature nor the keys hash covers `invite`: removing it leaves valid keys with no proof. There are no other proofs (D-38).

Reader checks:
- `encryptionPublicKey` is not a low-order point; `signingPublicKey` and `recoveryPublicKey` are valid Ed25519 public keys (§2); the signature verifies with `signingPublicKey` (proof that the keys belong to the same holder). It proves nothing about who the member is; that comes from an owner's approval (§4.5, §4.6).
- `recoverySignature`, if present, is checked against the `recoveryPublicKey` of the keys the account **holds** at the current version (its roster entry, §6.1). Only then is the re-key **proven** (§6.8, SP-23). A signature by another recovery key, including the one this record carries, proves nothing.
- `invite`, if present, has a valid Ed25519 `publicKey` (§2), like every signing key a record carries, and signatures of 64 bytes, else the record is malformed. It is an **invite proof** only for an account that holds no version yet (its first join, `awaiting-approval`, §6.9), when `invite.ticketSignature` verifies with the `signingPublicKey` of an owner in the current version's owner list (§4.5) over `("invite-ticket", teamId, bytes invite.publicKey, optional<string> invitee)`, with `invitee` the record's `accountId` (a **bound** invite) or absent (an **unbound** one), which names that owner as the issuer; a ticket bound to another account proves nothing; and `invite.signature` verifies with `invite.publicKey` over the record's `keysPayload` (SP-24). For any other account, `invite` proves nothing.
- A proof that doesn't verify is reported as absent; it never makes the record invalid. A record with no valid proof is approved only by a human after the out-of-band check (§6.5, §6.8).
- In a team's list, a record that fails these checks, or declares a version or suite the reader doesn't know, is left out, as if unpublished, wherever the list serves to verify the chain, build an overview, reconcile or approve; a roster entry naming it then fails as one naming an unpublished record (`key_mismatch`). Numbering new keys and `foreign-member-keys` count every published version (D-58). Each account's versions form a **consecutive history** from 1 (writers number one above it, §5.9): a record listed above the highest version k with every version 1..k published, whatever their contents, is left out the same way, and numbering ignores it, so a server listing one far above can't block or overflow the next keys (review 052 C); `foreign-member-keys` counts the same history (review 055 E). Removing one published record hides every later version of that account, so shared records are never removed (§11). Two records for one version are `TRUST_FAILURE` (`key_mismatch`) where an owner reads the list (§6.9); chain verification takes the first one listed and fails (`key_mismatch`) unless it has the keys hash the roster pins, so either way the server gains no keys, only an unavailable team.

### 4.3 `member-keys-wrap`

A member's private keys for one team, wrapped by their account key. Private to the account.

| Field | Type |
| --- | --- |
| `accountId`, `teamId` | string |
| `memberKeysVersion`, `accountKeyVersion` | integer |
| `wrappedKeys` | `wrap` output |

Protection: `wrappedKeys = wrap(accountKey, "member-keys-wrap", accountId, teamId, u32 memberKeysVersion, u32 accountKeyVersion, bundle)`, where `bundle` = `signingSeed (32) ‖ encryptionSecretKey (32) ‖ enc(u32 version, bytes recordHash)`: 104 bytes, the last part being the anchor floor, which every bundle holds (D-66).

Two wraps listed for one team and `memberKeysVersion` are `TRUST_FAILURE` (`key_mismatch`) for that team, before the vault writes anything for it; an account rotation re-wraps one of them (review 059 D).

The **anchor floor** (D-48, D-52) is the account's root of trust for the team: version 1 when the account creates the team (§6.3), the tip of the chain verified at join (§6.4), then the tip of a chain verified from it, when the vault opens or exports the team (§5.8) and at a re-key (§5.9). A rotation keeps it (§5.7). How a device uses it is in §6.1 step 1.

Reader checks: `wrappedKeys`' ciphertext is at most 104 + 16 bytes, else `MALFORMED_RECORD` (§8 step 2); the plaintext is 104 bytes, with a 32-byte `recordHash` and nothing after it, else `DECRYPTION_FAILED`; the public keys computed from the bundle equal those in the `member-keys` record with the same `memberKeysVersion`; otherwise `TRUST_FAILURE` (reason `key_mismatch`).

In a list, a wrap that doesn't parse or doesn't open under the account key is absent: only the account key makes one, so it was never the account's (D-58). The vault skips it wherever it lists wraps, before filtering by team; an account's teams are those with at least one wrap that opens.

### 4.4 `team-state`

Removed before release (D-66): every bundle holds an anchor floor (§4.3), and a team's roots are the account's own (§6.1). The section number is kept so references stay stable.

### 4.5 `team-key-version`

Announces team key version n, names the team's owners for that version, and links it to version n−1. The records of a team form one hash chain: the team key chain, which is also the history of the owner list (D-07, D-19).

| Field | Type |
| --- | --- |
| `teamId` | string |
| `version` | integer n ≥ 1 |
| `prevHash` | 32 bytes: the record hash of version n−1; 32 zero bytes when n = 1 |
| `owners` | list of `{ accountId, signingPublicKey }`: the owners for version n, sorted by `accountId` (byte order), no duplicate `accountId`, 1–64 |
| `wrappedPreviousKey` | `wrap` output, or `null` when n = 1 |
| `roster` | list of `{ accountId, memberKeysVersion, keysHash, sealedTeamKey }`: the accounts receiving version n, sorted by `accountId` (byte order), no duplicate `accountId`, 1–1,000 |
| `signer` | `{ accountId, signingPublicKey }` |
| `createdAt` | integer |
| `signature` | 64 bytes |

Protection:
- `wrappedPreviousKey = wrap(teamKey_n, "team-key-link", teamId, u32 n, teamKey_{n−1})`.
- Each roster entry: `sealedTeamKey = seal(encryptionPublicKey, "roster-seal", u32 n, bytes keysHash, teamKey_n)`, to the keys whose `keysHash` (§4.2) the entry carries. `keysHash` binds the team, the account and its keys, so the context stays short: a roster entry is about 360 bytes of JSON with 36-byte ids.
- `payload = enc(string label("team-key-version"), teamId, u32 n, bytes prevHash, list<string accountId, bytes signingPublicKey> owners, list<string accountId, u32 memberKeysVersion, bytes keysHash, bytes sealedTeamKey> roster, optional<bytes> BLAKE2b-256(wrappedPreviousKey.nonce ‖ wrappedPreviousKey.ciphertext), string signer.accountId, bytes signer.signingPublicKey, u64 createdAt)`, and `signature` is the signer's Ed25519 signature over `payload`.
- The **record hash** is `BLAKE2b-256(payload)`. The signature isn't part of it, so the chain doesn't depend on how a signature is encoded.

Reader checks, for the chain from the client's anchor (or from version 1 at first contact) to the newest record:

1. Versions are consecutive: n, n+1, n+2, … with no gap.
2. **Version 1:** `prevHash` is all zeros, `wrappedPreviousKey` is `null`, and the signer is in its own `owners` list.
3. **Version n > 1:** `prevHash` equals the record hash of version n−1; `wrappedPreviousKey` is present; and the signer (same `accountId` **and** same key) is in the `owners` list of version n−1.
4. **Roster entries and owners are published keys:** every roster entry matches a valid `member-keys` record (§4.2) of its `accountId` and `memberKeysVersion`, with its `keysHash`, and for each owner, a valid `member-keys` record of that `accountId` has that `signingPublicKey` (D-46). Otherwise `TRUST_FAILURE` (reason `key_mismatch`). Owner and roster changes reported to the integration (SP-15) therefore name the account the keys belong to.
5. **Owners hold the version:** every owner has a roster entry whose `keysHash` is that of the `member-keys` record holding the owner's `signingPublicKey`, and the signer has a roster entry (with any of its keys: a signer approving its own re-key signs with its previous key). Otherwise `TRUST_FAILURE` (reason `key_mismatch`).
6. The chain contains every anchor the client holds (§6.1). If a version holds a different record: `TRUST_FAILURE` (reason `chain_conflict`). If the chain stops before an anchor: `TRUST_FAILURE` (reason `rollback`).

These checks need no team key, so a `pending` member verifies the chain too. A roster entry is the only way to hold a version (D-37). A reader opening its own roster entry also checks that its `keysHash` is that of its own keys, else `TRUST_FAILURE` (`key_mismatch`), and opens `sealedTeamKey` with the expected context. Opening `wrappedPreviousKey` with `teamKey_n` additionally confirms that `teamKey_n` is the key this record was made with.

**Owner rule.** A record for version n is valid only if its signer is in the `owners` list of version n−1. There's nothing else to compute: every owner change is a new version (§6.7), so the owner list of a version never changes after it's written.

### 4.6 `grant`

Removed before release (D-37): a version is held only through the roster of its record (§4.5). The section number is kept so references stay stable.

### 4.7 `item`

An item's header: its key, wrapped by the team key, and its encrypted manifest.

| Field | Type |
| --- | --- |
| `teamId`, `itemId` | string |
| `teamKeyVersion` | integer n |
| `createdBy` | string (an `accountId`) |
| `createdAt` | integer |
| `wrappedManifest` | `wrap` output |
| `wrappedItemKey` | `wrap` output |

Protection:
- `wrappedManifest = wrap(itemKey, "item-manifest", teamId, itemId, list)`, where `list` = `enc(list<u32 index, u64 ciphertextSize, bytes ciphertextHash, bytes meta>)`.
- `wrappedItemKey = wrap(teamKey_n, "item-key", teamId, itemId, u32 n, string createdBy, u64 createdAt, bytes BLAKE2b-256(wrappedManifest.nonce ‖ wrappedManifest.ciphertext), itemKey)`.

The manifest is encrypted under the item key, not the team key, so a share link holder can read it too. `wrappedItemKey` binds the manifest, so a member also detects a swapped manifest. `createdBy` is integrity against the server only: any member could write any value (TH-15, D-09 deferred).

Reader checks: manifest indexes are 0, 1, … in order, with 1–128 parts; each `meta` is at most 4096 bytes.

### 4.8 Item part

One part of an item, as raw binary: `stream(itemKey, "item-part", u32 index, plaintext)`.

The part binds only its index: it is tied to its item by the item's own key and by the manifest, which lists its size and ciphertext hash; the item's ids are bound in the `item` record (D-26).

Reader checks: the ciphertext's size and hash equal the manifest entry for `index`, then the stream decrypts (§3.4).

### 4.9 `inbox`

An inbox's key pair: public key in clear, private key wrapped by the team key.

| Field | Type |
| --- | --- |
| `teamId`, `inboxId` | string |
| `teamKeyVersion` | integer n |
| `publicKey` | 32 bytes |
| `createdBy` | string |
| `createdAt` | integer |
| `wrappedSecretKey` | `wrap` output |

Protection: `wrappedSecretKey = wrap(teamKey_n, "inbox-key", teamId, inboxId, u32 n, bytes publicKey, string createdBy, u64 createdAt, inboxSecretKey)`.

Reader checks: `publicKey` is not a low-order point (§2); the X25519 public key computed from the opened secret key equals `publicKey`, otherwise `TRUST_FAILURE` (reason `key_mismatch`).

### 4.10 `submission`

A sealed submission to an inbox, and its parts.

| Field | Type |
| --- | --- |
| `teamId`, `inboxId` | string |
| `submissionId` | string, chosen by the integration (§1) |
| `sealedEnvelope` | bytes |

Protection:
- `sealedEnvelope = seal(inboxPublicKey, "submission", teamId, inboxId, submissionId, body)`, where `body` = `enc(bytes contentKey, u64 createdAt, list<u32 index, u64 ciphertextSize, bytes ciphertextHash, bytes meta>)`.
- Each part is `stream(contentKey, "submission-part", u32 index, plaintext)`. As for items, a part binds only its index; the envelope binds the ids and lists every part (D-26).

Every submission uses a fresh `contentKey`, even a short text (D-14).

Reader checks: the envelope opens with the expected context; the manifest rules of §4.7; each part matches its size and hash, then decrypts.

---

### 4.11 `invite`

Removed before release (D-32, superseded by D-68): an invite is a link value (§3.5) and its proof a field of the joiner's `member-keys` record (§4.2); there is no invite record. The section number is kept so references stay stable.

### 4.12 `share`

> Readable from 1.2.0, where this format is frozen, and written from 1.3.0 (§10, D-71).

One link share of an item: the item key, wrapped under a secret that only this share's link carries. It isn't a key record: the library returns it, and the integration stores it and serves it to the link's holders (D-25).

| Field | Type |
| --- | --- |
| `teamId`, `itemId` | string |
| `shareId` | string, chosen by the integration (§1), unique within the item and **never used again** |
| `wrappedItemKey` | `wrap` output |

Protection:
- `shareSecret` = keyed BLAKE2b-256(key = `teamKey_n`, message = `enc(string label("share-secret"), teamId, itemId, shareId)`), where n is the `teamKeyVersion` of the item's `item` record (§4.7). It is derived with that record's `suite`, whatever suite the `share` record is written in, so a link shown again after a suite change is the same.
- `wrappedItemKey = wrap(shareSecret, "share-item-key", teamId, itemId, shareId, bytes manifestHash, itemKey)`, where `manifestHash` = BLAKE2b-256(`wrappedManifest.nonce ‖ wrappedManifest.ciphertext`) of the item's `item` record, as in §4.7, computed with that record's `suite`.

The hash ties the share to the item's content: every link of the item gives its holder the item key, and without it, one of them with whoever serves the records could give another link's holder a new manifest (review 092 B). An `item` record is write-once, so a share never goes stale.

The secret is derived, so a member gets the same link again without reading the stored record. The same `shareId` gives the same secret: using a revoked one again would bring its link back.

Reader checks: `wrappedItemKey.ciphertext` is at most 32 + 16 bytes, else `MALFORMED_RECORD` (§8 step 2); it opens with the expected context, the hash of the `item` record received with it included, to exactly 32 bytes, else `DECRYPTION_FAILED`.

---

## 5. Account operations

What the account vault does. Each step that can fail names its error.

### 5.1 Deriving the PIN key

1. Normalise the PIN to Unicode NFKC and encode it as UTF-8.
2. Check the `kdf` bounds (§2), else `MALFORMED_RECORD`. Take the public key the settings pin for `oprfKeyId` (§12); with none, `UNSUPPORTED_VERSION`, before any work (D-53).
3. `a` = Argon2id(PIN, `salt`, `opslimit`, `memlimit`), 32 bytes.
4. `info` = `enc(string label("pin-oprf"), accountId)`. `(blind, blindedElement, tweakedKey)` = POPRF `Blind(a, info, publicKey)` (RFC 9497 §3.3.3).
5. `(evaluatedElement, proof)` = `OprfService.evaluate(accountId, blindedElement, oprfKeyId, purpose)`, where `purpose` is `unlock` or `enroll`. This call is **never retried automatically**: each call spends one rate-limited attempt. A refusal is `PIN_RATE_LIMITED`. An element that isn't 32 bytes or a proof that isn't 64 is `MALFORMED_RECORD`.
6. Verify the proof against `tweakedKey`, else `TRUST_FAILURE` (`bad_signature`), before anything is derived; an evaluated element that is the identity or no valid ristretto255 encoding fails the same way (review 052 D); then `y` = POPRF `Finalize(a, blind, evaluatedElement, blindedElement, proof, info, tweakedKey)`, 64 bytes.
7. `pinKey` = keyed BLAKE2b-256(key = `a`, message = `enc(string label("pin-key"), accountId, bytes y)`).

Server side (SP-08):
- The server holds one POPRF key pair per `oprfKeyId` and evaluates with `info` built from the account it charges the evaluation to, never from the request, so an evaluation for one account doesn't help guess another (SP-08). It returns the evaluated element and its proof; the proof's nonce comes from a CSPRNG, since a repeated one reveals the key. The public key of each `oprfKeyId` reaches clients in the integration's code, never from the server (AS-02, D-53).
- The key id a new wrap uses is a client setting, `writeKeyId` (§12), as the Argon2id cost is (D-17). Replacing a key takes two releases: one that pins the new public key, so its wraps can be read, then one that makes it `writeKeyId`. The server keeps evaluating a retired key while wraps made under it may remain; they are upgraded on the next unlock (§5.4).
- `purpose` only lets the server split its limits. Both purposes produce the same `pinKey`, so **every** evaluation is a usable PIN guess: the server must enforce one **total** budget per account across both purposes ([server contract](scope.md#server-contract), rule 2).

### 5.2 Deriving the recovery key

1. Normalise the phrase as BIP-39 requires (NFKD), with case and whitespace ignored as in §5.10, and check its checksum, else `WRONG_CREDENTIAL`.
2. `seed` = BIP-39 seed (64 bytes).
3. `recoveryKey` = keyed BLAKE2b-256(key = `seed`, message = `enc(string label("recovery-key"), accountId)`).
4. The **recovery signing key** (D-33) is the Ed25519 key pair whose seed is keyed BLAKE2b-256(key = `seed`, message = `enc(string label("recovery-signing-key"), accountId)`). Its public half is `recoveryPublicKey`.

Both are derived when the user types the phrase, used for the one operation that needed them, and wiped. Neither is ever stored.

### 5.3 Setting up an account

1. Generate `accountKey` (version 1) and a 16-byte `salt`.
2. Derive the `pinKey` (§5.1, purpose `enroll`). Create the PIN `account-key-wrap`.
3. Register this device (§5.5).
4. Store the two wraps and set the current version to 1, atomically.
5. Set up recovery (§5.10). Until then the account can unlock with the PIN and its devices, but can't create or join a team (`RECOVERY_NOT_SET_UP`).

### 5.4 Unlocking

The account key opens only with one of three credentials: this device, the PIN or the recovery phrase (SP-19).

- **Same device.** Read the `deviceKey` and `deviceId` from `LocalKeyStore`, fetch that device's wrap at the current version, and unwrap. If the wrap is gone (revoked, or removed by a rotation), or can't be read (it doesn't parse, or doesn't open under this device's key, D-58), the device must register again: `DEVICE_NOT_REGISTERED`.
- **PIN.** Fetch the PIN wrap, derive the `pinKey` (purpose `unlock`), unwrap. Then register the device (§5.5). With no PIN wrap at the current version (after a rotation without a PIN, D-40): `PIN_NOT_SET_UP`, before any server evaluation. A PIN wrap that doesn't parse is `WRONG_CREDENTIAL`, before any evaluation too (D-58).
  - **Upgrade on unlock:** if the wrap's Argon2id cost is below the current writer setting, or its `oprfKeyId` isn't the settings' `writeKeyId`, derive a new `pinKey` from the same PIN (new salt, current settings, purpose `enroll`) and replace the PIN wrap (§5.6). The extra evaluation counts in the account's budget. If only the upgrade fails, the unlock stands and the old wrap is kept; the vault reports it (`pin-upgrade-failed`) and doesn't try the upgrade again in that vault (a new page or a new vault tries once more), so a failing key service never spends an evaluation per unlock.
- **Recovery phrase.** Fetch the recovery wrap (one that doesn't parse is `WRONG_CREDENTIAL`, D-58), derive the `recoveryKey`, unwrap; a `wrappedRecoveryPublicKey` that isn't the phrase's is reported (§4.1, D-56). `unlockWithPhrase` stops here (D-70): the vault holds the account key, as on a device with no stored state, with nothing written to the key store. `recover` goes on: it registers the device (§5.5) and sets a new PIN (§5.6), the phrase being the current credential. Unlocking with the phrase and registering the device need no server evaluation, so they work even when the PIN budget is used up; only setting the new PIN waits for it. They happen first: if setting the PIN is refused (`PIN_RATE_LIMITED`), the account stays unlocked on this device with its previous PIN wrap. If someone else may have set that PIN, secure the account with the phrase alone (§5.11).

### 5.5 Registering and revoking a device

- **Register.** With the `accountKey` open: generate `deviceKey` and `deviceId`, keep both in `LocalKeyStore`, and store a device wrap at the current version. The wrap is fetched from the server at each unlock and never cached on the device.
- **List.** `listDevices()` returns, for every device wrap at the current version that parses (D-58; a session can still create well-formed ones, so the list is for display only), its `deviceId` and whether it is this device (by `deviceId`; whether this device's wrap still opens is `status().deviceRegistered`); `status()` also gives this device's `deviceId`. Human-readable names and dates belong to the integration's own data, keyed by `deviceId`: they are for display only, never for a security decision, since the server controls which wraps it lists.
- **Inactivity.** The server may stop serving a device wrap unused for a period set by the integration ([server contract](scope.md#server-contract), rule 7). The device then gets `DEVICE_NOT_REGISTERED` and registers again with the PIN or the recovery phrase, which limits how long a forgotten device stays able to unlock.
- **Revoke.** Ask the server to remove the device's wrap, which it stops serving and archives (rule 7, D-39). From then on, the device can't unlock the account again (SP-10). That's the whole guarantee of revocation (D-21). The integration also ends that device's sign-in sessions, so it can't fetch other private records.

If the device may have been used by an attacker while unlocked, revocation isn't enough: they may have copied the account key and the member keys of every team the device opened. The remedy is `secureAccount` (§5.11): the account key rotation (§5.7, SP-11) and a re-key in each team (§6.8, SP-12), with floors checked against the vault's own anchor (D-54). The library offers it; the integration decides whether to guide users through them (TH-10).

### 5.6 Changing the PIN, replacing the recovery phrase

**Current credential (D-41, SP-25).** Changing the PIN or replacing the phrase needs, besides the open `accountKey`, a current credential, checked before anything is written:
- the current PIN: fetch the live PIN wrap and open it (§5.1, purpose `unlock`; one evaluation). The opened key must equal the open `accountKey`, else `WRONG_CREDENTIAL`; no PIN wrap is `PIN_NOT_SET_UP`;
- the current phrase: derive the `recoveryKey` (§5.2) and open the recovery wrap's `wrappedAccountKey` with it, else `WRONG_CREDENTIAL`. This is the only check of a phrase; the vault then uses the recovery public key derived from it (D-56).

A PIN change takes the current PIN or the phrase (only the phrase when the current version has no PIN wrap, D-40). A phrase replacement takes the current phrase or the current PIN. A first recovery setup (§5.10), with no recovery wrap at the current version, takes the current PIN (D-61). A change given no credential is `MALFORMED_RECORD`.

**PIN.** With the `accountKey` open and a current credential checked, create the new wrap with a new `salt` and store it in place of the old one, with a `replace` (§12), or as a new wrap when the current version has none (D-40). The old credential stops working at once: the server archives the old wrap without serving it ([server contract](scope.md#server-contract), rule 7; SP-09). It keeps archived wraps for a restore window, so an account whose wraps were replaced with garbage by someone holding its session can be restored through the integration's support process (TH-36, D-39).

**Recovery phrase.** With a current credential checked, set up a new phrase as in §5.10; its wrap replaces the old one, under the same rule. Then re-key every team the account has member keys for (§6.8), with the new phrase's `recoveryPublicKey`:
- if the user entered the **current** phrase, each re-key carries a `recoverySignature` by the recovery key derived from it: proven, and approved by owners' `reconcile` (SP-23); where the account is an owner, by its own `reconcile` (D-47);
- with the current PIN instead, the re-keys carry no proof, and an owner approves each by hand.

The teams to re-key are listed before anything is written, so a store error while listing writes nothing and the pending phrase is kept (review 030 A). Each team is re-keyed in its own write. The operation reports the teams re-keyed and those that failed, a team whose bundles fail their checks included (D-58); a failed team is retried with the re-key of §6.8, with the new phrase as `phrase` and the old one as `oldPhrase`, to keep it proven (D-49, D-56).

### 5.7 Rotating the account key (D-10)

1. Open the current `accountKey` (version a), and read the PIN and recovery wraps of version a: the **credential snapshot**, read before any other step, §5.11's included (review 074 B).
2. The user enters the current recovery phrase (D-41): derive the `recoveryKey` and check that it opens the current recovery wrap (§4.1), else `WRONG_CREDENTIAL`; with no recovery wrap, `RECOVERY_NOT_SET_UP`. If the user also enters a new PIN, derive its `pinKey` (purpose `enroll`); without one, the new version has no PIN (D-40).
3. Generate `accountKey` version a+1.
4. Create the recovery wrap for version a+1 (for the new phrase when §5.11 replaces it, else the current one), and the PIN wrap if a new PIN was entered. Without one, version a+1 has no PIN wrap until `changePin` sets one (D-40).
5. Last, right before the switch, with nothing else in between (review 073 C, 074):
   1. Read the PIN and recovery wraps of version a again. If either differs from the snapshot (changed, or upgraded by another device's unlock, §5.4), `STALE_VERSION`, with nothing written: a credential changed on another device meanwhile would otherwise be undone. The caller's retry runs every step again, so a phrase replaced meanwhile is then `WRONG_CREDENTIAL`. Nothing is retried automatically: step 2's evaluation is never spent twice (§5.1).
   2. List the `member-keys-wrap` records of version a, once, and re-wrap each that opens with version a+1, keeping its anchor floor (D-52), without checking it against its published record: that check runs when the team is opened (D-58). Listing last takes in what other devices wrote at version a until now: a team created, joined or re-keyed, a wrap deleted by `leaveTeam`, a floor raised.
   3. Create the current-device wrap for version a+1. Other devices' wraps are never compared: the rotation cuts them anyway (D-10).
6. Store everything and switch the current version to a+1, in one atomic batch. If the store reports a failure that isn't a refusal (`STORE_ERROR`), read the current version and the recovery wrap of version a+1: when the version is a+1 and that wrap's `wrappedRecoveryPublicKey` opens under the new `accountKey` to the key step 4 wrote, the batch was stored, and the rotation goes on as if the store had confirmed it (only this rotation holds that key, as in §6.6 step 6); otherwise `STORE_ERROR` (review 073 B).
7. The server stops serving every record of version a and archives it (rule 7, D-42). Other devices get `DEVICE_NOT_REGISTERED` on their next unlock. A write another device makes at version a after step 5's listing, before the switch applies, is archived with it: one round trip on an honest server, as long as the server makes it (SP-09, SP-26 Limits).

Rotation retires the account key only. Member keys are unchanged, so anyone who already copied a member keys bundle keeps that team's access until the member re-keys in that team (§6.8) (SP-11). §5.11 does both.

### 5.8 Opening a team (vault → session)

1. The vault fetches the `member-keys-wrap` for `teamId` at the current account key version and unwraps it.
2. It checks the bundle against the `member-keys` record (§4.3).
3. It verifies the chain (§6.1 steps 1–2), with the vault's own anchor as a root too, and records the newest version as the vault's anchor, never moving it down, except after a repair from an owner's anchor, which replaces it (§6.8, D-54); an export refuses with `TRUST_FAILURE` if the chain doesn't verify (§3.8). If its newest version is above the newest bundle's anchor floor, it replaces that bundle's `member-keys-wrap` with the same keys and that version as floor (`replace`, D-52); if it holds more than one bundle, it runs the clean-up of §6.8 step 4 in the same batch. On any failure it writes nothing.
4. It hands the bundles to the team session, directly in the same context, or as a sealed transfer to a receiver in another context (§3.8). The bundles carry the floor step 3's upkeep wrote, or the tip it verified when that write was refused, as a transfer does: every reload of the session starts there (review 079 D). The `accountKey` never leaves the vault (SP-02).

### 5.9 Creating member keys, leaving a team, deleting an account

Anything that wraps or unwraps a member keys bundle needs the `accountKey`, so it runs in the vault:

- **Create member keys** (when creating or joining a team, and when re-keying): requires recovery to be set up, else `RECOVERY_NOT_SET_UP`. The `memberKeysVersion` is one above the account's consecutive history of published `member-keys` records for the team (§4.2), or 1 for none (D-43, D-58: every bundle is published with its wrap): keys someone else published under the account never block it. Generate the signing key and the encryption key; publish the `member-keys` record with the account's `recoveryPublicKey`, read from the recovery wrap (§4.1), and a `recoverySignature` when the user entered the phrase (§4.2); store the `member-keys-wrap` with its anchor floor (§4.3, D-50): version 1 for a new team (§6.3), the verified chain's tip on a join (§6.4), and on a re-key the newest version of a chain that contains every root the vault holds for the team: the newest bundle's floor and the vault's own anchor (§5.8), or, when the caller gives an anchor from an owner, that anchor alone (§6.8). If the roots conflict or the chain doesn't verify, the re-key fails with `TRUST_FAILURE` and writes nothing (D-54). Then open the team (§5.8).
- **Leave a team:** delete this account's `member-keys-wrap` records for the team. Refused with `LAST_OWNER` if the account is an owner in the newest version of the team key chain, which the vault verifies first (§6.1 steps 1–2, no team key needed): it steps down first, by `setOwners` without itself (§6.7), which keeps at least one owner, so the only owner can't leave (D-65). The member's keys stay valid for the history they already had; the remaining owners rotate without them in the keep list (§6.6). Sessions and receivers of the team opened before the leave keep working until they are closed, and write until an owner rotates the account out: close them (review 076 E).
- **Delete an account:** delete every record private to the account (§11). The integration must refuse while the account is a listed owner of a team, for the same reason as above (TH-18, D-65).

### 5.10 Setting up recovery (D-35)

1. **Begin.** With the `accountKey` open, the vault generates a recovery phrase (§3.6) and keeps it in memory. It returns the phrase for the integration to show. Beginning again replaces the phrase held.
2. **Confirm.** With a current credential (§5.6: the current PIN when there is no recovery wrap, D-61), the user enters the phrase. It must equal the one held, compared after Unicode NFKD normalisation with case and whitespace ignored, else `WRONG_CREDENTIAL`. Derive the `recoveryKey` and the recovery signing key (§5.2), create the recovery `account-key-wrap` with `wrappedRecoveryPublicKey`, and store it; the vault then forgets the phrase.

Recovery is set up when a recovery wrap exists at the current account key version. Replacing a phrase (§5.6) runs the same two steps. The teams `rekey-needed` then names are the ones the server lists: a team it hides isn't reported, so the integration compares them with its product's teams and re-keys a missing one with `rekey(teamId, { phrase, oldPhrase })` (§6.8, TH-05, review 061 F).

### 5.11 Securing an account (D-36)

For a device that may have been used while unlocked, a leaked PIN or a leaked phrase, or after a support restore (TH-48), run from a device the attacker didn't control, after the integration has ended the account's other sign-in sessions, so nobody publishes keys over its re-keys (D-43). Input: the recovery phrase; optionally, and recommended, a new phrase (D-45), the one `beginRecoverySetup()` showed (§5.10 step 1), typed back; and optionally a new PIN: without one, for example when the PIN budget is spent (TH-44), the account has no PIN until `changePin` sets one (D-40). Without recovery set up: `RECOVERY_NOT_SET_UP`; a phrase that isn't the current one, or a new phrase that isn't the one held (compared as in §5.10 step 2): `WRONG_CREDENTIAL`, before anything is written.

1. Read §5.7's credential snapshot first, before the phrase checks and the PIN refusal below. List the account's teams: those with a wrap that opens (D-58), so a store error here writes nothing (review 030 A); then add every team whose wrap the rotation re-wrapped, which step 2 re-keys too: a team the server hid from the first listing is never left on the old keys unreported (review 059 C). Then rotate the account key (§5.7) with the phrase, the new phrase if given, and the new PIN if given. The rotation re-wraps every wrap that opens, a re-key still pending included: telling a pending re-key from the keys a roster holds would take a chain the server can roll back or fail, and either way it steers what is kept (review 067 A). This cuts every other device: their wraps belong to the retired version (D-10). With a new phrase, the recovery wrap of the new version is for it, so the replaced phrase opens nothing of that version (SP-11).
2. For every team the account has member keys for, in its own write: create new member keys (§5.9) with the `recoveryPublicKey` derived from the new phrase, if given, else from the current one, never read back from the server (D-56), whose record carries a `recoverySignature` by the **current** phrase's recovery signing key (§4.2): proven against the keys each team holds (SP-23). Each new floor comes from a chain containing every root the vault holds, or from an anchor an owner gave for the team (`anchors`), as in §5.9; so a floor planted with the stolen account key fails the team instead of being carried, on a device whose vault verified the team; on one whose vault never did, a planted floor is trusted (TH-20).
3. Report the teams re-keyed and those that failed: a team whose re-key failed, and a team in `teamIds` (the teams the integration's product says the user belongs to) with no wrap that opens, which is repaired with a proven `rekey` and an owner's anchor (D-60). Retry a failed team before approving the account's own keys there by hand: until then, that team's held keys include any bundle the vault re-wrapped, unproven, which `reconcile` leaves to a human (D-47, review 063 A), or a proven re-key copied while it was pending, which it approves (TH-13). A failed team is retried with the re-key of §6.8: with a new phrase, that phrase as `phrase` and the one given here as `oldPhrase`, which the team's held keys still carry (D-49, D-56); without one, this phrase as `phrase`. One that failed on its roots is retried with an anchor from an owner.

A new PIN that opens the current PIN wrap is refused with `MALFORMED_RECORD` before anything is written: a retired version stays served to a stateless device, and the old PIN would open it (SP-19). The check is one evaluation with purpose `enroll`, the share the new PIN wrap draws on (§5.1). It is skipped when the current version has no PIN wrap, one that can't be read, or one whose `kdf` the reader refuses (`UNSUPPORTED_VERSION`, `MALFORMED_RECORD`; D-58), and when that share is spent: setting the new PIN then fails too (`PIN_RATE_LIMITED`), so the old PIN is never set again unchecked, unless that one evaluation is refused and the next one answered (the OPRF service, TH-51), or a session made the PIN wrap unusable (D-58), or the server serves the current PIN wrap as absent: with a PIN thief (A8), the old PIN then still opens the retired version (SP-19, review 059 G).
4. Wipe the phrases and the keys derived from them; the vault forgets the new phrase it held.

Each team's owners approve the new keys at their next `reconcile` (§6.9, SP-23). Where the account is an owner, its own next `reconcile`, from this device, approves them (D-47), in a single-owner team too. Until a team approves them, keys copied by the attacker still open what that team writes.

---

## 6. Team operations

What a team session does.

### 6.1 Loading and verifying team state

Run when a team session starts, before any other team operation.

1. **Collect anchors.** An anchor is a (version, record hash) pair this account already verified. The **roots** are the newest bundle's anchor floor (§4.3), which only the vault writes, from a chain it verified, and the local anchor (`LocalKeyStore`); in the vault's context, the vault's own anchor too (D-54). Nothing the server stores is a root (D-66). With no root at all, this is a first contact: the chain is accepted as the server presents it (TH-04).
2. **Verify the chain.** Fetch the team key version records from the lowest root (or from version 1 at first contact) to the newest, and check them (§4.5). The chain must contain **every** root, so each is linked to the floor. A local anchor can be written outside the vault (a script or someone with the device): linked to the floor, it can't choose the chain. The client adopts nothing newer than its anchors before this check passes. This order matters: the anchor comes from what the client verified, never from the record it's about to check.
3. **Report changes.** For every record of the verified chain above the lowest root (the version step 2 fetched from), compared with the previous version: if its owner list differs, report to the integration the signer and the owners added, removed or re-keyed; if its roster differs, the signer and the accounts added, removed or re-keyed (a different `keysHash`) (SP-15, D-44).
4. The current version n is the newest record of the verified chain.
5. Find this member's newest access: the newest version whose roster has an entry for one of its keys (§4.5). Check it and open it. For a version above 1, open its `wrappedPreviousKey` with the opened key. The keys and version it names are the keys the account **holds**.
6. Work out the access state (§9).
7. **Advance the local anchor** to version n (`LocalKeyStore`), never moving it down: the store compares and writes in one step for every context sharing it (§12, review 057 B). The vault advances the floor itself when it opens or exports the team (§5.8).

Any `TRUST_FAILURE` puts the team in the `unverified` state for this session.

### 6.2 Opening an earlier team key version

To open version m below the held version n: for k = n down to m+1, unwrap `wrappedPreviousKey` of record k (already checked in §6.1) with `teamKey_k` to get `teamKey_{k−1}`. Opened versions are cached for the session.

Records below the lowest anchor aren't fetched by §6.1. When a version below it is needed (to open an older key, or to find an older roster entry), the client fetches the missing records and checks only that each one's record hash equals the `prevHash` of the record above it, down to version 1's all-zero `prevHash` if reached. Any mismatch is `TRUST_FAILURE` (`chain_conflict`); missing records are `rollback`. The hash links pin them to a record already verified, so their signatures and owner lists need no new check.

A session keeps the older records it fetched across its reloads, when the reloaded chain starts on a record it holds, with the same record hash: they are pinned by that link and never become a root. A device session therefore reads a team's history below its floor at most once (review 079).

### 6.3 Creating a team

1. The vault creates the creator's member keys (§5.9), at the next `memberKeysVersion`: 1 unless keys were already published under the account for that team id; the roster entry names that version.
2. Generate `teamKey_1`.
3. Create the version record for version 1: owners and roster are the creator; `prevHash` all zeros; no `wrappedPreviousKey`.
4. Store the record with the member keys in one atomic batch; the bundle's anchor floor is version 1 and its record hash (§4.3).
5. Save the anchor (§6.1 step 7).

### 6.4 Inviting and joining a team

1. **Invite (owner).** `owner.createInvite()` draws a 32-byte invite seed (§3.6), derives its Ed25519 key pair, signs the ticket with the caller's owner signing key (§3.5), wipes the invite secret key, and returns `encodeInvite` of the current version's anchor, the seed and the ticket's signature. Nothing is stored. The integration builds the link on the owner's client and delivers it outside the server (TH-04, TH-43). `team.inviteAnchor()` returns the bare anchor, for anchor codes and repairs (§6.8). Both first catch up to this context's local anchor, as writes do (§7.1 step 1): a link or anchor made after a removal this context's store verified is rooted at or above it (review 061 D).
2. **Join.** The invite from the link is passed to `joinTeam(teamId, { invite })`, or a bare anchor as `joinTeam(teamId, { anchor })` (for a link the server delivers); both may be given. The vault:
   1. decodes every link value (§3.5), before anything is derived or fetched;
   2. verifies the chain from each given anchor and from its own anchor for the team, if it has one (§4.5, §6.1 step 2, D-59): the chain must contain all of them, else `TRUST_FAILURE` (`rollback`, `chain_conflict`), before writing anything. With none, it verifies from version 1: the join is a first contact (TH-04), also for an existing member whose wraps the server withholds on a device with no vault anchor;
   3. with an invite, checks the ticket, bound to its own account or unbound, against the `signingPublicKey` of an owner in the verified tip's owner list, else `TRUST_FAILURE` (`bad_signature`), before writing anything: an invite bound to another account is refused;
   4. creates the member's keys for the team (§5.9) with the verified chain's tip as their floor and as its own anchor (D-48, D-50, D-54), so every device of the member, in any context, starts from it; with an invite, the record carries the invite proof (§4.2), and the vault wipes the seed and the invite secret key, on success and on failure.

   When the link reached the joiner outside the server, a server can't present a forged team, and an owner can tell the joiner's keys from keys the server shows (SP-24).

   If the account already has keys for the team, the vault verifies the chain from every root it holds, the given anchors, its own anchor and the bundle's floor, writes nothing, and leaves the floor as it is: it can fail with `TRUST_FAILURE` even with no anchor given. To repair an existing member on a device whose wraps are gone, use `rekey(teamId, { phrase, anchor })` with an owner's anchor (§6.8), which keeps the re-key proven; `joinTeam` with that anchor makes unproven keys.
3. The member is `pending` until an owner approves their keys (§6.5).

### 6.5 Approving members (owner)

1. Fetch and check the member's `member-keys` record (§4.2), with its proof.
2. The owner confirms the request is genuine (AS-06), unless it is a re-key proven by the recovery key (§6.8). For a join proven by an invite (§4.2), the proof stands for the out-of-band check of the keys: they were made by whoever holds the link its issuer delivered (SP-24, TH-43); admitting the account stays the owner's decision. The library reports the member's identity, keys and proof.
3. Keys of the caller's own account are approved only when the **newest** bundle its session holds has them (D-47): an older bundle still held, re-wrapped by `secureAccount` (§5.11) or not yet cleaned up, never counts (review 061 A). This holds in every rotation (`approve`, `rotate`, `setOwners`), else `TRUST_FAILURE` (`key_mismatch`) before anything is written; the overview never offers others (review 052 A).
4. Approve by a rotation (§6.6) that adds those keys to the roster (D-37). The owner names the keys they reviewed by version and keys hash (the handle of §6.9, D-55); the account's newest published record must have that keys hash: a newer version is `STALE_VERSION` (keys replaced by a re-key, or published after the review, are never approved), the same version with another hash is `TRUST_FAILURE` (`key_mismatch`). Several approvals, joins and re-keys alike, share one rotation.

Any member can list who holds the current version, with who signed it (`team.members()`): its roster. A newly admitted member is visible to everyone (SP-15). This is detection, not prevention: a member admitted by a stolen owner key can read until someone notices and rotates.

### 6.6 Rotating the team key (owner)

1. Open the current version n. The caller must be in the `owners` list of version n, else `NOT_AN_OWNER`. If this context's local anchor (its `LocalKeyStore`, shared by the contexts that share the store) is above n (another context verified a newer version), reload, and stop with `STALE_VERSION` (review 059 B). Removing the caller's own account (`remove` naming it) is `MALFORMED_RECORD`, before anything is written: the caller is always kept, and leaving is `leaveTeam` (review 061 E).
2. **Recipients.** Every account the caller **keeps** (an explicit allowlist, normally the integration's active members) that holds version n, in its roster, plus every account whose keys this rotation **approves** (§6.5). The caller is always kept. Each receives **one** set of keys:
   - its newest published `member-keys` record, if this rotation approves it (for a new member, the only option), and only if it has the keys hash the approval names (§6.5, D-55), else the rotation stops before anything is written;
   - otherwise the keys it holds, resolved from their `member-keys` record and checked against the roster's `keysHash`, else `TRUST_FAILURE` (`key_mismatch`).

   Only access to the **current** version counts, so an older roster entry is never carried forward, and an account's older keys never receive the new version. An account left out of the list loses access to the new version: forgetting someone costs them access, never leaks it. More than 1,000 recipients, or a record over 384 KiB of JSON (§2), is `MALFORMED_RECORD`, before anything is written.
3. Owners of version n+1: the same list as version n, unless the owner list changes (§6.7). Every owner must be a recipient.
4. Generate `teamKey_{n+1}`. Create the version record n+1 (§4.5): `prevHash` = record hash of version n, `wrappedPreviousKey = wrap(teamKey_{n+1}, "team-key-link", …, teamKey_n)`, the roster with `teamKey_{n+1}` sealed to each recipient's keys, signed by the caller.
5. Store it. This makes n+1 current. If the server refuses because n is no longer current, stop with `STALE_VERSION`.
6. Reload the team (§6.1). A chain served below n+1 is `TRUST_FAILURE` (`rollback`), and a version n+1 that isn't the record built in step 4 is `TRUST_FAILURE` (`chain_conflict`); either way the session is `unverified`: the caller wrote n+1, so it never keeps writing under `teamKey_n` (review 057 C), nor reports a change the server acknowledged without storing it (review 059 A). Before sending the record, the session sets a **write floor** at n+1, kept in memory whatever the store or the reload answers, refusals included: a write, an invite or an anchor below it reloads first, and is `STALE_VERSION` with nothing sent if the session is still below it; a rotation below it reloads too, and is then built from the version the session stands on: the owner retrying the rotation that failed. A rotation that failed after it was sent, or whose reload failed, never leaves the session writing under `teamKey_n` (review 076 B, 077 B). A session opened again starts without the floor (SP-07 Limit).

A rotation is one record: it is never half done (D-34).

### 6.7 Changing the owner list (owner)

Every owner change is a rotation (§6.6) whose new version carries the new owner list (D-13, D-19). There is no separate owner record.

1. Choose the new owner list. New owners must hold version n, or have keys the same rotation approves; their signing keys come from their `member-keys` records. The rotation must keep or approve every owner of the new list, else `MALFORMED_RECORD`, before anything is built.
2. Run the rotation (§6.6) with that list in version n+1. The record, signed by an owner of version n, carries the owner list and the roster in one write: an owner change is never half applied.
3. When an owner is removed: members listed in a current roster the removed owner signed are listed for the caller to review before step 2 includes them. This is a **warning**, not a guarantee: access later re-signed by another owner no longer shows as coming from the removed owner (SP-15).

Adding an owner, removing an owner and replacing an owner's signing key (after a re-key) are all this one operation. Any single owner can run it, so a team with two or more owners never depends on one person (SP-16).

A removed owner isn't in the owner list of version n+1 or any later version, so their signatures are refused for all of them, by every client whose roots are at or above the removal; a client whose roots are all below it (a joiner with an invite made before the removal, a device served an older floor) can be shown a fork the removed owner signs, with the server (TH-38, review 049 B). They still hold versions up to n (AS-07), but can't give any version to anyone (TH-33).

### 6.8 Re-keying a member

1. The vault creates new member keys for the team with the next `memberKeysVersion` (§5.9), with its floor from a chain containing every root, or from an anchor an owner gave (`rekey(teamId, { anchor })`, the repair for a device with no anchor, a planted floor, or a team whose wraps are gone, since with an owner's anchor it runs when the vault holds no bundle, D-59; it replaces every root, this device's local anchor included, and is trusted as given, so it must reach the user from an owner outside the server, TH-04) (§5.9, D-54), and, if the user entered the current recovery phrase (`phrase`, checked as in §5.6), its `recoveryPublicKey` and a `recoverySignature`: by `phrase`, or by `oldPhrase` when given, a phrase whose recovery key a bundle the vault holds for the team carries (D-49, D-56). Without a phrase, the keys carry the recovery wrap's key and no proof. The member stays able to read with the old keys until the rotation.
2. An owner approves the new keys by rotating the team key (§6.6), naming the keys reviewed (§6.5). The library classifies the request:
   - **proven**: a `recoverySignature` that verifies with the recovery key of the keys the account holds (§4.2). Owners' `reconcile` approves it, unless the account is an owner (SP-23): then only its own `reconcile` does, holding the keys (D-47); an owner's unproven re-key is approved by hand, its own included (review 063 A);
   - **unproven**: anything else. The owner verifies out of band (AS-06, TH-37). The old keys can't vouch for the new ones, since an attacker may hold them (D-38).

   Whatever the class, the rotation is the approval: the new version is sealed to the new keys, and the old keys receive nothing (SP-12). The approval is pinned to the reviewed `memberKeysVersion`: keys published after the review, for example by someone holding the member's session (TH-37), are never approved by it, and for an owner never replace their signing key in the owner list. Keys below the version the account holds are never approved: `TRUST_FAILURE` (`key_mismatch`), before anything is written; the server hid the held record, and those keys are retired (review 057 A).
3. If the member is an owner, the same rotation replaces their signing key in the owner list (§6.7).
4. **Clean-up (vault).** When the vault opens or exports the team (§5.8) and holds more than one bundle for it, it verifies the chain (§6.1 steps 1–2). If the newest version's roster has an entry for the newest bundle's keys, the older bundles open nothing the chain doesn't give: in one batch, the vault deletes their `member-keys-wrap` records. Otherwise, or on any failure, it keeps every bundle. This runs once per approved re-key and keeps an account's wraps at one per team.

The new keys receive the current version, and the chain gives every earlier one.

### 6.9 Owner overview and `reconcile` (D-31)

**Overview.** For an owner, the library reports, for each account the integration lists and each account holding the current version:
- its status: `no-keys`, `awaiting-approval` (keys published, never in a roster), `approved` (holds the current version with its newest keys), `outdated` (held only an older version), `rekey-awaiting-approval` (holds the current version, newer keys published);
- the newest keys as a handle `{ accountId, memberKeysVersion, keysHash }`, `keysHash` in base64url, which every approval takes (§6.5, §6.8, D-55);
- the proof those keys carry: `recovery` (§6.8), `invite` with the issuing owner's `accountId` and whether the invite was bound to this account (§4.2, only for `awaiting-approval`), or `none`. A recovery proof never stands for an owner's re-key: only that owner's own `reconcile` approves it (D-47);
- whether the account is an owner, and whether it is in the integration's active list.

Deciding `outdated` may need roster entries below the loaded chain: the client then fetches older records (§6.2). Two `member-keys` records for one account and version are `TRUST_FAILURE` (`key_mismatch`) (D-55), and so is a held version whose record the list leaves out: a server hiding an account's newest keys would make its older, retired keys read as a re-key (review 057 A). So is an account whose newest listed keys are below a version it held in any roster down to version 1, fetched as for `outdated`: an `outdated` account would otherwise be re-admitted with keys it retired (review 061 B); an approval checks the same. `rekey-awaiting-approval` is only ever keys above the held version.

Warnings, each naming the operation that clears it:
- `single-owner` (D-06), cleared by an owner change;
- `members-awaiting-approval` (`awaiting-approval` and `outdated` active accounts) and `rekeys-awaiting-approval`, cleared by an approval;
- `rotation-needed` (an account holding the current version is no longer active), cleared by `reconcile`;
- `invite-shared` (an `awaiting-approval` account proven by an invite whose public key another account's published `member-keys` record also carries: one link used twice, TH-43), naming those accounts; cleared by approving or leaving the requests. A record copying the key without a valid proof counts too, so it is a hint to look, not proof of reuse, and each join is still an owner's decision (review 048 A).

**`reconcile(activeAccountIds, options)`** plans from the overview, then writes:

1. **Remove:** accounts holding the current version that aren't in `activeAccountIds` are left out of a rotation, except owners: removing one is an owner change, left to a human (`inactive-owner`). The caller is always kept.
2. **Approve proven re-keys:** active accounts holding the current version, not owners of it, whose newest keys are proven by their recovery key: the rotation approves those keys.
   **Approve the caller's own re-key:** if the caller holds the current version and its newest published keys are the keys of the newest bundle its session holds (D-47, review 061 A) and are proven by the recovery key of the keys it holds (§4.2): a server hiding the newer bundles can make an older one the session holds, made by someone who held the account key, read as the newest, and that one carries no proof (review 063 A); a proven re-key copied from the vault while it was pending passes both checks, accepted (TH-13, review 065 A, 067 A). An unproven re-key of its own is `owner-rekey`, which the owner approves by hand (§6.5) after comparing the handle with the keys this device made. If both hold, the rotation approves them, signed with its previous owner key and replacing it in the owner list (§6.8 step 3). Another owner's re-key is `owner-rekey`.
3. If step 1 or 2 found anything, run one rotation (§6.6) keeping every other holder and approving the keys of step 2. An approval whose keys are no longer the account's newest when the rotation is built is dropped: that account receives the new version with the keys it holds, and the next run classifies its newer keys. If no removal and no approval remains, nothing is written (D-64).
4. Return the report: the version rotated to, if any; the accounts removed and re-keys approved; and everything else needing a human, with its handle and reason (`awaiting-approval`, `outdated`, `rekey-unproven`, `owner-rekey`, `inactive-owner`).

Rules (SP-22):
- `reconcile` never gives a version to a first-time joiner, to an `outdated` account, to unproven keys, or to another owner's new keys, never adds or removes an owner, and replaces only the caller's own owner key, with keys its session holds and its recovery key proves (D-47). **Automatic actions only reduce access**; widening it needs a proof the rules accept, or a human.
- On `STALE_VERSION` (another owner wrote first), it reloads the team (§6.1) and plans once more; a second conflict is returned to the caller. Keys published after the plan don't cause it: that approval is dropped (D-64).
- `options.dryRun` returns the plan without writing; the report says whether it was a dry run.

---

## 7. Content operations

What a team session (and, for links and inboxes, an outside client) does with content. The application passes plaintext and `meta` and gets ciphertext to store; it passes ciphertext and gets plaintext and `meta` back. It never sees `itemKey`, `contentKey` or a team key (D-15). Where parts and submissions are stored is the integration's choice (D-25); the key records `item` and `inbox` go to the key store. A `share` record is stored like content (§4.12).

### 7.1 Creating an item

Creation is a draft, sealed last (D-27), so the integration can upload each part as it is encrypted and keep a large file out of memory.

1. **Start.** Check the access state is `ready` (§9), else `NOT_GRANTED`. Generate `itemKey`. No id is needed yet. Every write at the current version (an item here, an inbox in §7.4) first reads this context's local anchor and, if it is above the session's version, reloads (§6.1): a context never writes below a version its device verified, even when the server accepts it (SP-07, review 059 B).
2. **Add parts,** in order, i = 0, 1, …: `stream(itemKey, "item-part", u32 i, content)` (§4.8), either buffered (the content in, the ciphertext out) or streamed (chunks in, ciphertext chunks out). The draft records each part's size, ciphertext hash and `meta`. The integration stores each ciphertext where it wants, before the item is sealed.
3. **References** (optional): `partRef(content)` for any part (§3.9).
4. **Seal** with the `itemId`. Check the access state is still `ready`. Build the manifest and the `item` record (§4.7) under the current version n at sealing, which may be newer than at the start: the parts don't depend on it. Store the `item` record in the key store. If the server refuses it because the current version moved (another owner rotated, D-37), reload the team (§6.1) and seal once more at the new current version; if the version didn't move (for example, the `itemId` is taken), or the second write is refused too, stop with `STALE_VERSION`. The draft is then closed and its key wiped. From the start of the seal, the draft takes no other seal, part or reference: they throw, and a discard waits for the seal to end before wiping the key (review 063 B). A seal that reached the key store binds the draft to its `itemId`, whatever came back: after a failure the draft takes no new part and seals only under that id, or is discarded, so two items never share one key even when the store kept a seal it reported failed (review 076 A, 077 A). A seal refused before the store (an invalid id, `NOT_GRANTED`, a closed session) leaves the draft as it was.

The item exists, for readers, once its `item` record is stored. Parts of a draft never sealed open with no key; deleting them is the integration's job (D-27).

### 7.2 Opening an item (member)

1. Fetch and check the `item` record from the key store (§8).
2. Open `teamKey_n` (§6.1, §6.2), unwrap `wrappedItemKey`, unwrap `wrappedManifest`. The result is an opened item: each part's index, `meta` and size.
3. **Open a part on demand,** with the ciphertext the integration fetched from its storage:
   - buffered: refuse with `MALFORMED_RECORD`, before the integration downloads it, a part whose manifest size exceeds `maxBufferedSize` (§3.4); check its size and hash, then decrypt (§4.8);
   - streamed: decrypt the chunks as they come; the stream ends with `DECRYPTION_FAILED` if it is incomplete or doesn't match the manifest (SP-18).

A ciphertext that doesn't match its manifest entry, or a part the integration can't produce, is `DECRYPTION_FAILED`: the item is incomplete.

### 7.3 Sharing an item by link

Each link is a **share** with its own secret (D-71), so an item can have several links, each turned off on its own.

**Create, or show again.** `shareItem(itemId, shareId)`:

1. Fetch and check the `item` record (§8), open `teamKey_n` and unwrap `itemKey`, as in §7.2 steps 1–2. Like any read, it needs the team key of the record's version, not the access state `ready` (§9); without it, `NOT_GRANTED`.
2. Derive `shareSecret` and build the `share` record (§4.12), then wipe the keys.
3. Return `encodeShareSecret(shareSecret)` (§3.5) and the record. Nothing is written to the key store.

The integration stores the record with the share, and builds the link with `teamId`, `itemId` and `shareId` reachable from its path and the secret in the fragment, handled with the share-link checklist ([scope.md](scope.md#what-the-integration-does), D-22). A second call for the same `shareId` gives the same link and an equivalent record, so a call whose result was lost is simply repeated.

**Open.** The recipient's client decodes the secret (§3.5; `takeLinkKey({ kind: "share" })` in a browser) and is given the `share` and `item` records by the integration.

1. Check both records (§8 steps 1–3) against the ids it expects.
2. Unwrap `wrappedItemKey` with the secret and the hash of the `item` record's `wrappedManifest` (§4.12), then wipe the secret.
3. Unwrap `wrappedManifest` with the item key, and open parts on demand as in §7.2 step 3.

The recipient can't check `createdBy` or the team key version. They get integrity of the content and manifest only, against the link's secret: another person who has the same link, with whoever serves the records, can give them a new manifest and parts, which members would refuse (TH-23). Someone who opened another link of the item can't: the share binds the manifest, though a streamed read of forged parts fails only at its end (§3.4).

**Revoke.** The integration stops serving the share, then destroys its record (SP-27). It gives outsiders an item's record and parts only through a link that is still active, the older form included: someone who opened a share knows the item key, and can write an older link with it (review 089 D).

**Older form (deprecated for new links).** `shareLinkKey(itemId)` returns `encodeLinkKey(itemKey)`: the item's own key, the same in every such link, so none can be told apart or ended by its key. It stays available, and `openSharedItem` reads these links for as long as the items exist (§10): decode the key, check the `item` record, then step 3 above. Nothing binds the manifest to such a link: whoever opened any link of the item can, with whoever serves the records, give its holders a new one.

A link sent by the integration's server exposes its key to that server, in either form (TH-23).

### 7.4 Creating an inbox

1. Check the access state is `ready`.
2. Generate an X25519 key pair. Create the `inbox` record under the current version (§4.9) and store it in the key store, retrying once at the new current version if it moved, as in §7.1.
3. Return `encodeLinkKey(publicKey)`. The integration builds the link with `teamId` and `inboxId` in the path and the public key in the fragment.

**Showing an inbox's link again** (D-67). Fetch the `inbox` record and check it as in §7.6 step 1: the record (§8), the unwrap of the inbox secret key with `teamKey_n` (`NOT_GRANTED` for a version this session doesn't hold), and the recomputed public key; wipe the secret key, on a failure too. Return `encodeLinkKey(publicKey)`. A record the server changed doesn't unwrap; one that a holder of version n built with the server opens like the real one, even for an inbox created after that holder's removal (TH-50).

**Replacing an inbox.** An inbox keeps its key pair for life, so a member removed later can still open submissions sent to it, if they also obtain the ciphertexts (TH-30, D-20). Replacing an inbox creates a new key pair under the current team key version, with a new link; the old link stops being usable for new submissions once the integration retires it. When to replace is the integration's decision. A link shown again with `inboxLinkKey` is still exposed to a removed member together with the server (TH-50).

### 7.5 Submitting to an inbox (sender)

A submission is a draft too (D-27).

1. **Start:** decode the public key from the link (§3.5) and generate `contentKey`. No id is needed yet.
2. **Add parts,** in order: `stream(contentKey, "submission-part", u32 i, content)`, buffered or streamed; the draft records sizes, hashes and `meta`. The integration uploads each ciphertext.
3. **References** (optional): `partRef(content)` (§3.9).
4. **Seal** with the `submissionId` the integration chose (§1): seal the envelope (§4.10) to the public key **from the link** (SP-14), and return the `submission` record. The integration stores it with the parts.

If the integration's page fetches the inbox public key from its server instead of reading it from the link, the server chooses the key (TH-21).

### 7.6 Opening a submission (member)

1. Fetch the `inbox` record from the key store, open `teamKey_n`, unwrap the inbox secret key and check it against `publicKey` (§4.9).
2. Check the `submission` record the integration gives (§8) and open the envelope with the expected context (§4.10). The result is an opened submission: `createdAt`, and each part's index, `meta` and size.
3. Open each part on demand, as in §7.2 step 3.

---

## 8. Verification order

Every record is checked in this order. The first failure stops processing (fail closed).

1. **Shape:** a JSON object whose `v` is an integer, `suite` a string and `type` the expected record type. Else `MALFORMED_RECORD`.
2. **Version and suite:** `v` and `suite` are in the supported list. Else `UNSUPPORTED_VERSION` (SP-17). The rest of the shape depends on `v`, so it is checked next: the required fields and types for that version; byte fields decode as base64url without padding, to the right length; integers, lists and ids within the bounds of §2; nothing unknown. Else `MALFORMED_RECORD`.
3. **Context:** the ids in the record equal the ids the caller asked for (team, item, share, inbox, account). Else `TRUST_FAILURE` (reason `context_mismatch`).
4. **Signature and trust:** signatures, the owner rule, chain continuity and anchors. Else `TRUST_FAILURE`.
5. **Decryption:** `unwrap`, `open` and `stream` with the expected context. Else `DECRYPTION_FAILED`.
6. **Post-checks:** recomputed public keys match, sizes and hashes match the manifest. Else `TRUST_FAILURE` (reason `key_mismatch`) or `DECRYPTION_FAILED`.

No plaintext and no key is returned before every step has passed (SP-18).

---

## 9. Team access states and errors

### Access states

What a team session reports to the integration after loading (§6.1):

| State | Meaning | Can read | Can write |
| --- | --- | --- | --- |
| `not-joined` | This account has no member keys for the team. | No | No |
| `pending` | Member keys exist, but no access to the current version yet. | Versions up to the newest it holds | No |
| `ready` | An entry in the current version's roster. | All versions | Yes |
| `unverified` | A trust check failed in this session. | No | No |

`unverified` never clears by itself within a session, and the library never retries automatically: it signals tampering or a bug, and the integration should surface it.

### Errors

| Code | Meaning | Retry? |
| --- | --- | --- |
| `MALFORMED_RECORD` | A record or link value has the wrong shape, or an argument is invalid (for example an owner left out of a rotation's `keep`). | No |
| `UNSUPPORTED_VERSION` | Unknown `v` or `suite`: update the library. On an account-key wrap the library already reads, a session may have rewritten it: support restores it, and a device whose own wrap it is clears its local state (D-58, review 069 C). | No |
| `TRUST_FAILURE` | A signature, owner rule, chain or context check failed in a record (a caller who simply isn't an owner gets `NOT_AN_OWNER`). Carries a `reason`: `bad_signature`, `not_an_owner`, `chain_conflict`, `rollback`, `context_mismatch`, `key_mismatch`. | No |
| `DECRYPTION_FAILED` | Authenticated decryption failed: wrong key, tampered or truncated data. | No |
| `WRONG_CREDENTIAL` | The PIN or recovery phrase didn't open the account key. | Yes, by the user |
| `PIN_RATE_LIMITED` | The server refused another PIN evaluation. | Later, or use the recovery phrase |
| `DEVICE_NOT_REGISTERED` | This device has no current wrap (revoked or rotated). | After a PIN or recovery phrase unlock |
| `PIN_NOT_SET_UP` | The account has no PIN at its current version (rotated with the phrase alone, D-40). | Unlock with the phrase or a device, then set a PIN |
| `NOT_GRANTED` | The member doesn't hold the version required. | After an owner approves |
| `STALE_VERSION` | A write used a version that is no longer current; a write, invite or anchor is below the version a failed rotation of the session sent (§6.6 step 6); a credential changed or was upgraded during an account rotation (§5.7 step 5); or an unlock was overtaken by a rotation. | After reloading team state, or retrying the failed team rotation; an account rotation, by running it again; an unlock, by unlocking again |
| `LAST_OWNER` | The account is a listed owner: it steps down first (`setOwners` without it); the only owner can't (D-65). | After stepping down, or after another owner removes it |
| `NOT_AN_OWNER` | The caller isn't an owner of the current version, so it can't run an owner operation (a caller without current access gets `NOT_GRANTED`). | No |
| `RECOVERY_NOT_SET_UP` | No recovery wrap at the current version: needed to create or join a team, and by every operation that takes the phrase (§5.4, §5.7, §5.10, D-35). | After setting up recovery, or a support restore |
| `STORE_ERROR` | `RecordStore` or `OprfService` failed (network, server). | Yes, except PIN evaluations |

Error messages never contain keys, plaintext or record contents.

---

## 10. Versioning

How the protocol changes without breaking stored data.

- **Readers dispatch on what a record declares** (`v`, `suite`) and support a fixed list. **Writers always use the newest.**
- A released label, layout or field meaning **never changes**. A new layout is a new `v` for that record type, with its own frozen vectors.
- A new algorithm set is a new `suite` (a post-quantum one is drafted in §15, TH-32). Seals use the recipient key's suite.
- Changes ship in **two releases**: first readers that understand the new format, then writers that produce it. A reader never replaces a record it can't read because of its `v` or `suite`.
- Stored records stay readable as long as the data they protect exists.

---

## 11. Server rules per record

The [server contract](scope.md#server-contract) applied to each key record. Content (item parts, submissions) isn't covered (D-25): see the note below the table.

| Record | Identity on the server | Rule |
| --- | --- | --- |
| `account-key-wrap` | account, version, method, deviceId | Write-once, created only at the version current once its batch applies, counting a switch in that batch (D-58). Served only to the account. A recovery wrap may be created after the version's other wraps (§5.10). Replaced with `replace`, which needs a live record. Archived on replacement (at once), revocation (after a short delay at most) or retirement of the version: the server stops serving it and keeps it for a restore window (rule 7, D-39); the identity is unique among live records only. A device wrap may also stop being served after a period of inactivity. The switch of current version is atomic with the new wraps. |
| `member-keys` | team, account, memberKeysVersion | Write-once. Written only by its account, at that account's newest `memberKeysVersion` for the team plus one, or 1 (D-43, defence in depth: readers verify every record regardless). Readable by the team's members. |
| `member-keys-wrap` | account, team, memberKeysVersion, accountKeyVersion | Created once, only in the batch that creates its `member-keys` record, or in a rotation's batch at the version it switches to (D-58); changed only by `replace`, which moves its anchor floor (D-52). Served only to the account. Archived when replaced or deleted, and with its account key version when it is retired (rule 7, D-42). |
| `team-key-version` | team, version | Write-once; version must be current + 1, which makes it current. The signer must be the caller and hold the capability the integration maps to the cryptographic owner role (defence in depth, D-30); the listed owners aren't checked (scope, rule 8). Writers keep the record's JSON within 384 KiB (§2), about 1,000 roster entries with 36-byte ids; the server accepts records of that size. |
| `item` | team, item | Write-once; `teamKeyVersion` must be current. Readable by the team's members, and by whoever the integration lets open the item's links, by the route it chooses. |
| `inbox` | team, inbox | Write-once; `teamKeyVersion` must be current. Readable by the team's members. |
| Team creation | — | Version 1 and the creator's member keys in one atomic batch. |
| OPRF evaluation | account | One key pair per `oprfKeyId`; `info` built from the account charged, never from the request; a proof with each evaluation (D-53). One total budget per account across `unlock` and `enroll`; the purposes may only split it. |
| Account key version restore | account | A support action, outside `RecordStore` (D-42, SP-26): the chosen archived version becomes current again, the records of later versions are archived, and its own records are served again. |

**Deletes.** A client's `delete` applies only to its own account's private records (`account-key-wrap`, `member-keys-wrap`), which are archived. Public key records are never deleted through `RecordStore`, and an identity once written is never written again, even after the integration removes the record ([server contract](scope.md#server-contract), rule 3).

**Content, stored by the integration.** Item parts (team, item, index), submission records and their parts (team, inbox, submission, index) are checked by readers against their key record or envelope, wherever they are stored. Recommended, not relied on: keep them write-once, and don't present an item until its `item` record is stored. Parts of a draft never sealed (§7.1) open with no key and can be deleted.

**Shares** (§4.12) are stored by the integration too. It serves a `share` record only while that share is active, destroys it on revocation or with its item, and never uses a `shareId` again (D-71).

---

## 12. API shape (informative)

How the operations above surface to developers. Names are indicative; the exact TypeScript API is defined with the implementation (its API reports are the reference).

Operations are asynchronous. An expected failure (§9) is thrown as a `ConvoyError` carrying its `code` and, for `TRUST_FAILURE`, its `reason` (D-23). "Throws X" below names such a code.

```ts
// Account vault: holds the account key; only what needs it runs here (scope, "Key custody").
vault.status()                            → { account: "not-set-up" | "locked" | "unlocked", deviceRegistered, deviceId,
                                          //   recovery: "not-set-up" | "set-up", pin: "not-set-up" | "set-up" }
                                          //   throws TRUST_FAILURE (rollback) below the version this device accepted (§4.1)
vault.warnings()                          → recovery not set up; no PIN (D-40); teams whose keys need re-keying (`rekey-needed`; answer: rekey with the phrase, D-56);
                                          //   teams with keys this vault didn't make, or whose bundles fail (`foreign-member-keys`, D-43, D-58; answer: secureAccount, D-54);
                                          //   a PIN upgrade that failed (`pin-upgrade-failed`; a failed proof: report it, TH-51);
                                          //   a recovery wrap naming another key than the typed phrase's (`recovery-key-mismatch`; answer: secureAccount, D-56);
                                          //   recovery not set up is added to the others, never instead of them (review 061 C)
vault.setup(pin)                          // then set up recovery before any team work
vault.beginRecoverySetup()                → { recoveryPhrase }   // held in memory until confirmed (§5.10)
vault.confirmRecoveryPhrase(phrase, { currentPhrase } | { currentPin }) → { rekeyed, failed }
                                          // a replacement needs one and re-keys teams (§5.6, D-41); a first setup the PIN (D-61)
vault.unlock()                            // device; throws DEVICE_NOT_REGISTERED
vault.unlockWithPin(pin)                  // upgrades an outdated PIN wrap (§5.4); throws PIN_NOT_SET_UP
vault.recover(phrase, newPin)             // unlocked even if setting the PIN is refused (§5.4)
vault.unlockWithPhrase(phrase)            // no device, no PIN, no write: reading with no server (§5.4, D-70)
vault.changePin(newPin, { currentPin } | { phrase })   // D-41; creates the PIN wrap when there is none (D-40)
vault.listDevices()                       → { deviceId, current }[]   // current: this device (§5.5)
vault.revokeDevice(deviceId)              // the device can't unlock again; see §5.5
vault.rotate({ phrase, newPin? })         // keeps the phrase; without newPin, no PIN until changePin (D-40, D-41)
vault.secureAccount({ phrase, newPhrase?, newPin?, anchors?, teamIds? }) → { rekeyed: teamId[], failed: teamId[] }
                                          // §5.11, D-40; newPhrase: from beginRecoverySetup, typed back (D-45)
vault.createTeam(teamId)                  // creator is the first owner; throws RECOVERY_NOT_SET_UP
vault.joinTeam(teamId, { invite?, anchor? }) // the invite from the link (D-68), or a bare anchor, checked first (§6.4, D-48); "pending" until approved
vault.rekey(teamId, { phrase?, oldPhrase?, anchor? }) // new member keys; `phrase`: the current one, proven (§6.8); `oldPhrase`: signs instead (D-49, D-56);
                                          //   `anchor`: from an owner, the root for the new floor (D-54), also with no bundle (D-59)
vault.leaveTeam(teamId)                   // throws LAST_OWNER for a listed owner: step down first (D-65); NOT_GRANTED with no wrap that opens, nothing deleted (review 069 C)
vault.lock()                              // a call still running keeps the key it took and finishes; a rotation it finishes, or an unlock or setup() still running, leaves the vault locked (review 069 A, 071 E)
vault.openTeam(teamId)                    → TeamSession   // same context
vault.exportTeamKeys(teamId, request)     → transfer      // another context (§3.8)

// Receiving context (split layouts): one receiver per transfer.
createTeamKeyReceiver(accountId, teamId)  → { request, openTeam({ store, anchors }, transfer) → TeamSession }

// Team session: one team's keys.
team.state                                // "not-joined" | "pending" | "ready" | "unverified"
team.ownerChanges                         // owner list changes since this device or context last verified the team (D-57)
team.memberChanges                        // roster changes (accounts added, removed, re-keyed) since then (D-44)
team.owners()                             → accountId[]
team.members()                            → the current roster, with who signed it
team.inviteAnchor()                       → Promise<string> // a bare anchor: anchor codes and repairs (§6.8)
team.owner()                              → TeamOwner     // throws NOT_GRANTED (no current access), NOT_AN_OWNER

// Owner operations: plain data in and out.
owner.version                             // the current team key version
owner.createInvite({ accountId? })        → Promise<string> // an invite for a link the owner delivers, bound to accountId when given (§3.5, §6.4, D-68)
owner.overview(activeAccountIds)          → { version, owners, accounts: [{ accountId, status, keys?: handle,
                                          //   proof?: "recovery" | "invite" | "none", inviteIssuer?, inviteBound?, isOwner, active }], warnings }
owner.reconcile(activeAccountIds, { dryRun? })
                                          → { dryRun, rotatedTo?, removed, approvedRekeys, needsHuman }
owner.approve(handles)                    → { rotatedTo, approved }   // handles from overview, keys hash included (D-55): one rotation
owner.remove(accountIds)                  → { rotatedTo, approved }   // a rotation keeping every other holder; an owner: MALFORMED_RECORD (setOwners first)
owner.setOwners(owners, { keep?, approve? }) // always a rotation with the new owner list; keeps every holder by default; an owner neither kept nor approved: MALFORMED_RECORD
owner.grantedBy(ownerIds)                 → accounts in a current roster those owners signed (§6.7)
owner.rotate({ keep, approve? })          // low level: keep holders, add or replace approved keys; an owner left out of keep: MALFORMED_RECORD

// Content.
team.beginItem()                          → draft         // §7.1
draft.addPart(content, { meta? })         → ciphertext
draft.addPartStream(chunks, { meta? })    → ciphertext chunks
draft.partRef(content) / partRefStream(chunks) → string // §3.9
draft.seal(itemId)                        // stores the item record; retried once if the version moved (§7.1); the draft is closed while it seals
team.openItem(itemId)                     → opened: parts' meta and sizes
opened.part(index, source)                → plaintext     // source: bytes, chunks, or a fetcher
opened.partStream(index, source)          → authenticated chunks
team.shareItem(itemId, shareId)           → { linkKey, shareRecord }   // creates a share, or shows its link again (§7.3, D-71)
team.shareLinkKey(itemId)                 → string        // deprecated for new links: the item's own key (§7.3)
team.createInbox(inboxId)                 → { linkKey }   // retried once if the version moved (§7.4)
team.inboxLinkKey(inboxId)                → string        // the stored record's, checked (§7.4, D-67)
team.replaceInbox(inboxId, newInboxId)    → { linkKey }
team.openSubmission(inboxId, submissionId, submission) → opened: createdAt, parts' meta and sizes

// Outside the team: no account and no store. teamId and itemId/inboxId come from the
// link's path, linkKey from its fragment (takeLinkKey() in a browser).
linkClient.openShare(linkKey, teamId, itemId, shareId, shareRecord, itemRecord) → opened   // §7.3, D-71
linkClient.openSharedItem(linkKey, teamId, itemId, itemRecord) → opened   // links of the older form, always readable
linkClient.beginSubmission(linkKey, teamId, inboxId) → draft  // seal(submissionId) → submission record
```

Every argument and result of the vault's operations is plain data (strings, numbers, byte arrays, plain objects), so an integration can carry them over its own channel between contexts.

The integration implements `RecordStore`, `OprfService`, `LocalKeyStore` and `Clock` ([scope.md](scope.md#interfaces-the-integration-provides)).

### Interface contracts

What the library expects from each interface. A conforming server enforces the rules of §11 behind `RecordStore`; the library never relies on it for confidentiality or authenticity.

**`RecordStore`** is the key store: key records only (D-25). Records are addressed by their §11 identity (a *record key*: the record type and its identity fields). Content never goes through it.

| Method | Contract |
| --- | --- |
| `get(key)` | The record (a JSON value, parsed by the library) or `null`. |
| `list(query)` | The records matching a query, in identity order: an account's wraps at one account key version, its member keys wraps at one version, a team's team key versions from a given version, and up to an optional `toVersion` (both inclusive; a store may return more, never fewer: the library keeps only the range, review 079 A), a team's member keys records (optionally of one account). |
| `getAccountKeyVersion(accountId)` | The current account key version, or `null` for an account that was never set up. |
| `commit(ops)` | Applies every operation or none (atomic). Operations: `create` (a write-once record), `replace` (a live `account-key-wrap` or `member-keys-wrap`, archiving it), `delete` (archiving the record; only the caller's own private records, [server contract](scope.md#server-contract) rule 3), and `setAccountKeyVersion` (with the expected current version, archiving the old version's wraps) (D-39). |

A write that a server rule refuses (write-once, current version, the expected account key version, ordering) is reported by throwing the library's `StoreConflictError`: the library turns it into `STALE_VERSION`. Any other failure is `STORE_ERROR`. Private records (§11) are served only to their account: the integration authenticates the caller, the library never sees how.

**`OprfService`.** `evaluate(accountId, blindedElement, oprfKeyId, purpose)` returns the evaluated element and its proof (§5.1); a refusal by the rate limit is reported by throwing `RateLimitedError`, which the library turns into `PIN_RATE_LIMITED`. There is no key id query: the key id new wraps use is a setting (D-53).

**`LocalKeyStore`.** Keeps, on this device: per account, the device key and `deviceId`, the highest account key version accepted (SP-07), and per team the vault's own anchor (D-54), used by the vault; per account and team, the anchor (version, record hash), used by team sessions. In a split layout, each context implements the half it uses. Values that can't be read back are errors, never an empty result (§3.7). The setters of the account key version and of both anchors only **advance**: when the stored version is at or above the new one, they keep it, and the compare and the write are one step for every context that shares the store, so two contexts racing can't lower it (review 057 B). The library lowers one only on purpose, by deleting it first (an owner's anchor, D-54).

**`Clock`.** `now()` returns Unix seconds (§1).

**Settings.** The Argon2id writer cost and reader minimum (§2, D-17), `maxBufferedSize` (§3.4), and `oprf`: the public key of each `oprfKeyId` the client accepts and the `writeKeyId` new PIN wraps use (D-53). The library refuses settings below its hard floor, a public key that isn't a valid non-identity element, and a `writeKeyId` with no key (`MALFORMED_RECORD`).

---

## 13. Test vectors

Frozen JSON files under `test/vectors/`, each with inputs (including fixed random values), intermediate values and outputs. A change to a released vector means stored data would break. Protocol v1 is released with the library's 1.0.0. Before it, `item.v1.json` and `submission.v1.json` were regenerated for D-26, `team-key.v1.json`, `recovery-key.v1.json` and `link.v1.json` for D-33, D-34, D-37 and D-38, `team-key.v1.json` again for D-46, and `transfer.v1.json` for D-48; every vector is frozen from 1.0.0 on, and `share.v1.json` from 1.2.0 (D-71).

| File | Covers |
| --- | --- |
| `canonical.v1.json` | Every type of the canonical encoding |
| `wrap.v1.json` | `wrap` with each label, and tampering cases; member keys bundles, each with its anchor floor (D-66) |
| `seal.v1.json` | `seal` with context, wrong-context cases, low-order public keys |
| `stream.v1.json` | Empty, one-chunk, exact-multiple and multi-chunk streams; truncation |
| `pin-key.v1.json` | Argon2id, the RFC 9497 vectors, and the final combination |
| `recovery-key.v1.json` | BIP-39 seed, recovery key, recovery signing key, and member keys recovery signatures |
| `team-key.v1.json` | Version records and their chain (owners, rosters, hashes, links), opening one's roster entry; rosters without the signer or an owner, out of order, duplicated or empty; forks, rollbacks, gaps, owner-rule cases (a removed owner signing a later version), owner keys not matching `member-keys`, roster entries naming keys nobody published (D-46), and strict Ed25519 edge cases (non-canonical `S`, small-order keys and `R`) |
| `item.v1.json` | `item` record, manifest, parts bound by index (D-26); parts swapped, moved to another item, dropped |
| `link.v1.json` | Link values: item keys, inbox public keys and anchors, with their version prefix; refused prefixes, lengths and low-order keys |
| `invite.v1.json` | Invites (D-68): seed, invite key pair, ticket and invite value, and refused values (prefix, version, sizes, trailing bytes, an anchor or a key given as an invite); member keys records with an invite proof, and proofs that don't verify: no field, copied onto another account's keys, a ticket by a member who isn't an owner, a ticket of another key |
| `share.v1.json` | Shares (D-71): the derived secret, the record and the link value; refused cases: another team, item or share, a `"1"` value given as a share secret and the reverse, wrong lengths |
| `submission.v1.json` | Envelope and parts bound by index; envelope moved to another inbox or id |
| `transfer.v1.json` | Team key transfer requests and transfers (§3.8), each entry with its anchor floor (D-66): open, wrong receiver, other account or team, refused prefixes and low-order requests |
| `part-ref.v1.json` | Part reference key derivation and references (§3.9), for an item key and a submission content key |

---

## 14. Open points

None: every decision this document relies on is accepted ([decisions.md](decisions.md)).

Later, not in v1:
- fingerprints for out-of-band verification (D-11, which would add verified keys to the account's own records);
- author signatures (D-09);
- signed rotating inbox keys, so links survive a member removal without the exposure of TH-30 (D-20);

---

## 15. Post-quantum suite `cc1-xwing` (draft)

> **Draft, not released** (D-72). No released version of the library reads or writes it, and everything in this section can still change. Until it is frozen, `SUITE` below is the draft id `cc1-xwing-draft1`; each incompatible change takes the next number, and data written under a draft id is thrown away. Frozen, `SUITE` becomes `cc1-xwing`, for good, and the tables of the sections it extends point here.

Seals that resist a quantum computer, for the two stored things that depend on X25519: the team key in a roster and the content key of a submission (TH-32, SP-28). `cc1` stays the default and stays fully supported. Everything this section doesn't mention is as in §1–§13.

### 15.1 The suite

`cc1` (§2) with one primitive replaced:

| Purpose | Primitive | Sizes |
| --- | --- | --- |
| Seal to a public key | X-Wing: X25519 and ML-KEM-768 combined, so both must be broken (`crypto_kem_xwing`, draft-connolly-cfrg-xwing-kem) | public key 1216, secret key 32, ciphertext 1120, shared secret 32 |

`seal(publicKey, name, context…, body)`:

1. `(ct, ss)` = X-Wing encapsulate(`publicKey`). A public key libsodium refuses is `MALFORMED_RECORD`.
2. `{ nonce, ciphertext }` = `wrap(ss, name, context…, body)` (§3.1). Wipe `ss`.
3. Output `ct ‖ nonce ‖ ciphertext`: `body` plus 1160 bytes.

`open` checks the length (at least 1160 bytes), decapsulates, then unwraps with the expected context. Any failure is `DECRYPTION_FAILED`.

**Labels.** In this suite, `label(name)` = `"crypto-convoy/"`, then `SUITE`, then `"/"`, then `name`. A record declaring this suite uses these labels for everything it signs, hashes, wraps, seals or streams, its parts included, so a server that changes a record's `suite` makes it fail. `cc1` keeps the labels of §1. A hash of **another** record uses that record's own suite: `keysHash` is computed with the suite of the `member-keys` record, `prevHash` with that of the previous version.

**Records.** Only `member-kem` (§15.2), `team-key-version`, `inbox` and `submission` may declare this suite, and `member-kem` declares no other. Any other combination is `UNSUPPORTED_VERSION`. Member keys, wraps, items, shares, invites and transfers stay `cc1`: they are symmetric, signed, or never stored.

**Which suite a writer uses** is stated for each record in this section. It is never "the newest", and it isn't the recipient's: the record that contains a seal decides.

### 15.2 `member-kem`

A member's X-Wing public key for one version of their member keys. Public. It is **not** a re-key: it needs no approval, and its private half is derived from the bundle the member already holds.

`kemSecretKey` = keyed BLAKE2b-256(key = `signingSeed`, message = `enc(string label("member-kem-seed"), teamId, accountId, u32 memberKeysVersion)`), 32 bytes: the X-Wing secret key. `kemPublicKey` is computed from it. Neither the bundle (§4.3) nor a transfer (§3.8) changes. The derivation refuses an all-zero `signingSeed`: a wiped one would give a secret key anyone can compute.

| Field | Type |
| --- | --- |
| `teamId`, `accountId` | string |
| `memberKeysVersion` | integer ≥ 1 |
| `kemPublicKey` | 1216 bytes |
| `signature` | 64 bytes |

Protection: `signature = sign(memberSigningKey, "member-kem", teamId, accountId, u32 memberKeysVersion, bytes kemPublicKey)`.

Reader checks: the signature verifies with the `signingPublicKey` of the `member-keys` record of the same account and version, the one an owner's rotation seals to (§6.6 step 2); libsodium accepts the key. In a team's list, a record that fails, or whose suite the reader doesn't know, counts as **missing**.

**Publishing (vault).** With `postQuantum` on (§15.6), or in a team whose current version is in this suite:
- keys being created (§5.9) publish their `member-kem` in the same batch as their `member-keys` record;
- keys already published get theirs when the vault opens or exports the team (§5.8 step 3), after the chain verifies, for the keys the current version is sealed to and for the newest. The vault reads the record first and writes only if there is none, in a switched team too: an owner key thief can switch a team while a member has no record, and the record is what lets the next honest rotation keep that member. That holds when the account's own entry doesn't open, which is what such a version gives it: the vault publishes, then reports the failure. A refused write changes nothing else: the team still opens.

With `postQuantum` on, a published record that isn't the one the vault derives is reported by `warnings()` as `foreign-member-keys`; new member keys replace it (§6.8). With the setting off nothing is reported, in a switched team too: turn it on for every client once teams have switched.

**Server rule.** Identity: team, account, `memberKeysVersion`. Write-once, never deleted. Written only by its account, and only for a `member-keys` record that exists or is created in the same batch: otherwise someone with the account's session could write junk ahead of the next keys and make every re-key fail. Readable by the team's members. `RecordStore.list` gains a query for a team's `member-kem` records.

### 15.3 Team key versions

The layout of §4.5 is unchanged. In this suite:

- `sealedTeamKey = seal(kemPublicKey, "roster-seal", u32 n, bytes keysHash, teamKey_n)`, 1192 bytes, to the X-Wing key of the entry's keys. The recipient opens it with the `kemSecretKey` derived from the bundle that has that `keysHash`.
- `payload` carries `BLAKE2b-256(sealedTeamKey)` as `bytes` in each roster entry, instead of `sealedTeamKey` itself. Readers still require the seal; hashing it lets a later server contract drop old versions' seals without breaking the chain.

**A team switches as a whole.** One `cc1` seal in a roster would expose the team key, so rosters are never mixed.

| Current version | `postQuantum` | A rotation (§6.6) writes |
| --- | --- | --- |
| `cc1` | off | `cc1` |
| `cc1` | on | This suite if every recipient has a valid `member-kem` and the record fits 384 KiB; else `cc1` |
| This suite | on or off | This suite |

- **Never back.** Reader check, after §4.5 check 3: a `cc1` version after a version in this suite is `TRUST_FAILURE` (`chain_conflict`).
- **New teams** (§6.3) start in this suite with `postQuantum` on: version 1 and the creator's `member-kem` go in the creation batch.
- **In a switched team,** keys with no valid `member-kem` can't be approved. `approve`, `rotate` and `setOwners` refuse them with `MALFORMED_RECORD`, before anything is written. `reconcile` drops that approval and reports it (`no-post-quantum-key`): the account keeps the keys it holds, and removals still go ahead. A recipient's **held** keys with no valid record are `TRUST_FAILURE` (`key_mismatch`): an honest owner sealed the current version to one, so the server is hiding it, or a stolen owner key signed that version (TH-17). In the second case the account publishes its key when it next opens the team, and the rotation then works.
- **`reconcile` switches the team:** with `postQuantum` on, when steps 1 and 2 of §6.9 find nothing and the table above allows it, it runs one rotation keeping every holder and every key. Nobody gains or loses access (SP-22), except an account whose copied keys signed a `member-kem` of a thief's (TH-13).
- **Overview:** `suite`, the current version's, and `withoutPostQuantumKey`, the accounts holding the current version or awaiting approval with no valid `member-kem`.

The owner's client lists the team's `member-kem` records only when it builds a rotation or an overview, with `postQuantum` on or in a switched team. Members never read them. With 36-byte ids a record holds about 220 members; **the documented limit is 200**. A team whose record doesn't fit stays `cc1`; between the two, a team still switches. A switched team never goes back, so it can't outgrow the limit: a rotation whose record would pass 384 KiB is `MALFORMED_RECORD`, and members must leave before others join. A product whose teams may grow past it keeps the setting off.

### 15.4 Inboxes and submissions

An inbox created under a team key version in this suite is in this suite; one created under a `cc1` version is `cc1`. If the version moved before the write, the retry of §7.4 follows the new version's suite.

- **`inbox`:** `publicKey` is an X-Wing key, 1216 bytes, and the wrapped secret key its 32-byte secret. The check of §4.9 recomputes the public key from the secret.
- **`submission`:** its suite must be the inbox's, else `TRUST_FAILURE` (`context_mismatch`). The envelope is sealed with §15.1; its parts use this suite's labels.
- **Link:** a 1216-byte key doesn't fit a link, so the link carries its hash: `encodeInboxHash(publicKey)` = `"3"` followed by BLAKE2b-256(`enc(string label("inbox-public-key"), bytes publicKey)`) in base64url without padding (44 characters). `createInbox`, `replaceInbox` and `inboxLinkKey` return it, computed from the key the client made or recomputed, never from the record's field alone.

| Prefix | Values |
| --- | --- |
| `3` | Hash of an inbox public key in this suite |

**Submitting.** `beginSubmission(linkKey, teamId, inboxId, publicKey?)`. The integration serves the inbox's `publicKey` (the `inbox` record's base64url value) to the page.
- A `"3"` link needs `publicKey`: absent, or not 1216 bytes, is `MALFORMED_RECORD`; one whose hash isn't the link's is `TRUST_FAILURE` (`key_mismatch`), before anything is encrypted. The link still decides the key (SP-14, TH-21).
- A `"1"` link works as in §7.5 and ignores `publicKey`.

`takeLinkKey({ kind: "inbox" })`, for the inbox page, accepts `"1"` and `"3"`. Without `kind` it accepts only `"1"`. Two prefixes on one page don't let the link choose the operation (§3.5): both seal to the inbox, and whoever can rewrite the link can already put a key of their own in it (TH-21). Every other reader refuses `"3"`.

`cc1` inboxes keep working, and stay exposed, in a switched team too, until the integration replaces them (`replaceInbox`).

### 15.5 What the integration must do

- **Encrypt PIN wraps at rest** with a symmetric key kept with the OPRF keys, outside the database; backups, archived wraps and logs count as copies. A quantum computer finds the OPRF private key from its public key, which is in client code; with the wrap, it then guesses the PIN offline and reaches every team of the account. Without this duty, SP-28 doesn't hold for an account with a PIN. A wrap copied **before** the duty stays exposed until the account runs `secureAccount` with a new PIN.
- **Store `member-kem`** with the rule of §15.2.
- **Serve the inbox public key** to the submission page, and replace `cc1` inboxes.
- **Turn `postQuantum` on last,** once every client of the product runs a version that reads this suite: an older one refuses a switched team with `UNSUPPORTED_VERSION`.
- **Keep transfers on the device** (§3.8): a recorded transfer is an X25519 seal that holds a bundle.

### 15.6 The setting

`postQuantum` (§12, Settings), **off by default**. It governs publishing `member-kem` in `cc1` teams, switching, and new teams. Off, the library writes exactly the records of §4. It never governs reading, and never takes a switched team back. In a split layout (§3.8) the vault's context and the team session's each have it: the first publishes, the second switches. If only one is on, nothing breaks and the team just doesn't switch.

### 15.7 Before it is frozen

| To settle | How |
| --- | --- |
| X-Wing is still an Internet-Draft | Freeze only against its final algorithm, checked with its test vectors |
| Deriving `kemSecretKey` from `signingSeed` | A cryptographer's review: the derivation is permanent |
| Cost on phones, and of rosters near 200 members | Measured on real devices |
| The switch, with members away, owners racing and a hostile server | Security tests, the formal models, an `adversarial` review |

### 15.8 Draft vectors

`test/vectors/cc1-xwing.draft1.json`: the X-Wing draft's own vectors, the seal, the derived keys and `member-kem` records, a chain that switches, an inbox, its link and a submission, with refused cases for each. It isn't frozen and isn't in the list of §13: a new draft number gets a new file and removes the old one. At the freeze it becomes a `v1` file.
