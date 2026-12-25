/** A fixed set of primitives, named by the `suite` field of every record (§2, §10). */
export interface Suite {
  readonly id: string;
  /**
   * Starts every label (§1), so a payload made in one suite is never accepted in another. Frozen with
   * the suite: signatures, hashes and ciphertexts already stored contain it.
   */
  readonly labelPrefix: string;
  readonly sizes: {
    readonly key: number;
    readonly nonce: number;
    readonly tag: number;
    /** A signing public key. */
    readonly publicKey: number;
    /** A key seals are made to. */
    readonly encryptionPublicKey: number;
    /** What `blocks/seal` adds to its message: around the framed body in a box, around the body itself with a KEM. */
    readonly sealOverhead: number;
    readonly secretKey: number;
    readonly signature: number;
    readonly hash: number;
    readonly salt: number;
    readonly streamHeader: number;
    readonly streamChunk: number;
    readonly streamOverhead: number;
  };

  randomBytes(length: number): Uint8Array;
  /** Constant-time equality of equal-length secrets, MACs or hashes. */
  equal(a: Uint8Array, b: Uint8Array): boolean;
  /** Best-effort zeroing: JavaScript can't guarantee erasure. */
  wipe(...values: Uint8Array[]): void;
  /** Constant-time: whether every byte is zero, as a wiped key is. */
  isZero(value: Uint8Array): boolean;

  /**
   * Encryption and signing refuse an all-zero key (for `sign`, an all-zero seed half) with a plain
   * `Error`: a key wiped while a call used it (plan 040). Decryption doesn't check: a wrong key fails anyway.
   */
  aeadEncrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, plaintext: Uint8Array): Uint8Array;
  /** Throws `DECRYPTION_FAILED`. */
  aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, ciphertext: Uint8Array): Uint8Array;

  generateEncryptionKeyPair(): KeyPair;
  encryptionPublicKey(secretKey: Uint8Array): Uint8Array;
  /** Whether an encryption public key must be refused: of low order, or not a valid key of the suite. */
  isLowOrder(publicKey: Uint8Array): boolean;
  /** Set when the suite seals with a KEM (§15.1); `seal` and `sealOpen` are then not available. */
  readonly kem?: Kem;
  /** Throws `MALFORMED_RECORD` for a low-order key. */
  seal(publicKey: Uint8Array, message: Uint8Array): Uint8Array;
  /** Throws `DECRYPTION_FAILED`. */
  sealOpen(keyPair: KeyPair, sealed: Uint8Array): Uint8Array;

  generateSigningSeed(): Uint8Array;
  signingKeyPair(seed: Uint8Array): KeyPair;
  isValidSigningPublicKey(publicKey: Uint8Array): boolean;
  sign(secretKey: Uint8Array, message: Uint8Array): Uint8Array;
  /** Strict verification (§2); never throws. */
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;

  hash(message: Uint8Array): Uint8Array;
  keyedHash(key: Uint8Array, message: Uint8Array): Uint8Array;
  /** Incremental BLAKE2b-256, keyed when `key` is given (16–64 bytes). */
  hasher(key?: Uint8Array): Hasher;

  streamPush(key: Uint8Array): StreamPush;
  /** Throws `DECRYPTION_FAILED` for a malformed header. */
  streamPull(key: Uint8Array, header: Uint8Array): StreamPull;

  /** Argon2id within the library's hard bounds (§2). Throws `MALFORMED_RECORD` outside them. */
  passwordHash(password: Uint8Array, salt: Uint8Array, opslimit: number, memlimit: number): Uint8Array;
  /** Whether `publicKey` is a valid, non-identity POPRF server key (D-53). */
  oprfPublicKeyValid(publicKey: Uint8Array): boolean;
  /** POPRF `Blind` for public `info` against `publicKey`; `tweakedKey` is what the proof is checked against (§5.1). */
  oprfBlind(input: Uint8Array, info: Uint8Array, publicKey: Uint8Array): { blind: Uint8Array; blindedElement: Uint8Array; tweakedKey: Uint8Array };
  /**
   * POPRF `Finalize`, after checking the proof. Throws `MALFORMED_RECORD` for an element or proof of
   * the wrong size, `TRUST_FAILURE` (`bad_signature`) when the proof doesn't verify.
   */
  oprfFinalize(input: Uint8Array, info: Uint8Array, blind: Uint8Array, blindedElement: Uint8Array, evaluated: { evaluatedElement: Uint8Array; proof: Uint8Array }, tweakedKey: Uint8Array): Uint8Array;

  generateRecoveryPhrase(): string;
  /** Throws `WRONG_CREDENTIAL` for a phrase that isn't valid BIP-39. */
  recoverySeed(phrase: string): Uint8Array;
}

export interface KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface Kem {
  readonly ciphertextSize: number;
  /** A fresh shared secret for `publicKey`. Throws `MALFORMED_RECORD` for a key it refuses. */
  encapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  /** Throws `DECRYPTION_FAILED` for a malformed input; a wrong key gives an unrelated secret. */
  decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array;
}

export interface Hasher {
  update(data: Uint8Array): void;
  digest(): Uint8Array;
}

export interface StreamPush {
  readonly header: Uint8Array;
  push(chunk: Uint8Array, ad: Uint8Array, final: boolean): Uint8Array;
}

export interface StreamPull {
  /** Throws `DECRYPTION_FAILED` on a failed chunk or an unknown tag. */
  pull(chunk: Uint8Array, ad: Uint8Array): { message: Uint8Array; final: boolean };
}
