// The post-quantum suite (§15.1, D-72): cc1 with X-Wing for its seals. A draft: the id and the
// format change until it is frozen (§15.7).
import { decryptionFailed, malformed } from "../../errors.js";
import { cc1 } from "../cc1/index.js";
import { lib } from "../cc1/sodium.js";
import type { Kem, KeyPair, Suite } from "../suite.js";

const ID = "cc1-xwing-draft1";
const SECRET_KEY = 32;
const PUBLIC_KEY = 1216;
const CIPHERTEXT = 1120;

function publicKeyOf(secretKey: Uint8Array): Uint8Array {
  if (secretKey.length !== SECRET_KEY) throw malformed();
  const { publicKey, privateKey } = lib().crypto_kem_xwing_seed_keypair(secretKey);
  lib().memzero(privateKey);
  return publicKey;
}

const kem: Kem = {
  ciphertextSize: CIPHERTEXT,

  // libsodium refuses an X25519 half of low order and an ML-KEM key that isn't reduced.
  encapsulate(publicKey) {
    if (publicKey.length !== PUBLIC_KEY) throw malformed();
    try {
      return lib().crypto_kem_xwing_enc(publicKey);
    } catch {
      throw malformed();
    }
  },

  decapsulate(secretKey, ciphertext) {
    if (secretKey.length !== SECRET_KEY || ciphertext.length !== CIPHERTEXT) throw decryptionFailed();
    try {
      return lib().crypto_kem_xwing_dec(ciphertext, secretKey);
    } catch {
      throw decryptionFailed();
    }
  },
};

/** `cc1`'s box, never used here: `blocks/seal` goes through `kem`. */
const noBox = (): never => {
  throw new Error("crypto-convoy: this suite seals with its KEM");
};

export const cc1Xwing: Suite = {
  ...cc1,
  id: ID,
  labelPrefix: `crypto-convoy/${ID}/`,
  // ct ‖ nonce ‖ tag around the sealed body.
  sizes: { ...cc1.sizes, encryptionPublicKey: PUBLIC_KEY, sealOverhead: CIPHERTEXT + cc1.sizes.nonce + cc1.sizes.tag },
  kem,

  generateEncryptionKeyPair(): KeyPair {
    const secretKey = cc1.randomBytes(SECRET_KEY);
    return { publicKey: publicKeyOf(secretKey), secretKey };
  },
  encryptionPublicKey: publicKeyOf,
  isLowOrder(publicKey) {
    try {
      cc1.wipe(kem.encapsulate(publicKey).sharedSecret);
      return false;
    } catch {
      return true;
    }
  },
  seal: noBox,
  sealOpen: noBox,
};
