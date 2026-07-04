// Vault key hierarchy: AUK wraps the vault key; the vault key encrypts items.
//
// Why the indirection instead of encrypting items with the AUK directly?
//   - Password change = rewrap one 32-byte key, not re-encrypt every item.
//   - Sharing (future) = wrap the same vault key for another user's public key.
//   - The AUK touches exactly one ciphertext, minimizing exposure of the
//     password-derived key.
//
// All encryption is AES-256-GCM with a fresh random 96-bit IV per operation.
// GCM gives integrity as well as confidentiality: a tampered blob fails to
// decrypt rather than yielding garbage. AAD binds each ciphertext to its
// context (e.g. item id), so the server can't swap one item's blob into
// another's slot undetected.

import {
  fromBase64url,
  randomBytes,
  toBase64url,
  utf8,
} from "./encoding";

/** Wire/storage format for any encrypted payload. */
export interface EncryptedBlob {
  alg: "A256GCM";
  iv: string; // base64url, 12 bytes
  ct: string; // base64url, ciphertext || 16-byte GCM tag
  aad: string; // context label the blob is bound to (not secret)
}

export async function generateVaultKey(): Promise<Uint8Array> {
  return randomBytes(32);
}

async function encrypt(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: string,
): Promise<EncryptedBlob> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: utf8(aad) as BufferSource },
    key,
    plaintext as BufferSource,
  );
  return { alg: "A256GCM", iv: toBase64url(iv), ct: toBase64url(new Uint8Array(ct)), aad };
}

async function decrypt(key: CryptoKey, blob: EncryptedBlob): Promise<Uint8Array> {
  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64url(blob.iv) as BufferSource,
      additionalData: utf8(blob.aad) as BufferSource,
    },
    key,
    fromBase64url(blob.ct) as BufferSource,
  );
  return new Uint8Array(pt);
}

const AAD_VAULT_KEY = "finch/vault-key/v1";

/** Wrap the raw vault key under the AUK for storage on the server. */
export async function wrapVaultKey(
  auk: CryptoKey,
  vaultKey: Uint8Array,
): Promise<EncryptedBlob> {
  return encrypt(auk, vaultKey, AAD_VAULT_KEY);
}

/** Unwrap the vault key and import it as a non-extractable AES-GCM key. */
export async function unwrapVaultKey(
  auk: CryptoKey,
  blob: EncryptedBlob,
): Promise<CryptoKey> {
  const raw = await decrypt(auk, blob);
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function importVaultKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/**
 * Encrypt an item's JSON payload. The AAD binds the ciphertext to the item's
 * UUID so blobs can't be transplanted between items by a malicious server.
 */
export async function encryptItem(
  vaultKey: CryptoKey,
  itemId: string,
  payload: unknown,
): Promise<EncryptedBlob> {
  return encrypt(vaultKey, utf8(JSON.stringify(payload)), `finch/item/v1/${itemId}`);
}

export async function decryptItem<T = unknown>(
  vaultKey: CryptoKey,
  itemId: string,
  blob: EncryptedBlob,
): Promise<T> {
  if (blob.aad !== `finch/item/v1/${itemId}`) {
    throw new Error("Item blob is bound to a different item id");
  }
  const pt = await decrypt(vaultKey, blob);
  return JSON.parse(new TextDecoder().decode(pt)) as T;
}
