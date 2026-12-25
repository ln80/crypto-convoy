// seal / open (§3.2). crypto_box_seal has no associated data, so the context travels inside. With a
// KEM (§15.1), the shared secret wraps the body, and the context is that wrap's associated data.
import { bytes, Reader, type Field } from "../encoding/canonical.js";
import { labelled, type Label } from "../encoding/labels.js";
import { decryptionFailed } from "../errors.js";
import { concat, sameBytes } from "../internal/bytes.js";
import type { Kem, KeyPair, Suite } from "../suites/suite.js";
import { unwrap, wrap } from "./wrap.js";

/** Throws `MALFORMED_RECORD` for a public key the suite refuses (§2, §15.1). */
export function seal(
  suite: Suite,
  publicKey: Uint8Array,
  name: Label,
  context: readonly Field[],
  body: Uint8Array,
): Uint8Array {
  if (suite.kem) return kemSeal(suite, suite.kem, publicKey, name, context, body);
  return suite.seal(publicKey, labelled(suite, name, ...context, bytes(body)));
}

/** Throws `DECRYPTION_FAILED`, also when the label or context differs or bytes follow `body`. */
export function open(
  suite: Suite,
  keyPair: KeyPair,
  name: Label,
  context: readonly Field[],
  sealed: Uint8Array,
): Uint8Array {
  if (suite.kem) return kemOpen(suite, suite.kem, keyPair.secretKey, name, context, sealed);
  const message = suite.sealOpen(keyPair, sealed);
  try {
    const prefix = labelled(suite, name, ...context);
    if (!sameBytes(message.subarray(0, prefix.length), prefix)) throw decryptionFailed();
    const reader = new Reader(message.subarray(prefix.length));
    const body = reader.bytes();
    reader.end();
    return body;
  } catch {
    throw decryptionFailed();
  } finally {
    suite.wipe(message);
  }
}

/** `ct ‖ nonce ‖ ciphertext` (§15.1). */
function kemSeal(suite: Suite, kem: Kem, publicKey: Uint8Array, name: Label, context: readonly Field[], body: Uint8Array): Uint8Array {
  const { ciphertext, sharedSecret } = kem.encapsulate(publicKey);
  try {
    const wrapped = wrap(suite, sharedSecret, name, context, body);
    return concat(ciphertext, wrapped.nonce, wrapped.ciphertext);
  } finally {
    suite.wipe(sharedSecret);
  }
}

function kemOpen(suite: Suite, kem: Kem, secretKey: Uint8Array, name: Label, context: readonly Field[], sealed: Uint8Array): Uint8Array {
  if (sealed.length < suite.sizes.sealOverhead) throw decryptionFailed();
  const nonceEnd = kem.ciphertextSize + suite.sizes.nonce;
  const sharedSecret = kem.decapsulate(secretKey, sealed.subarray(0, kem.ciphertextSize));
  try {
    return unwrap(suite, sharedSecret, name, context, { nonce: sealed.subarray(kem.ciphertextSize, nonceEnd), ciphertext: sealed.subarray(nonceEnd) });
  } finally {
    suite.wipe(sharedSecret);
  }
}
