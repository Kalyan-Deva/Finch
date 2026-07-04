// Two-Secret Key Derivation (2SKD), modeled on 1Password's whitepaper.
//
// Two independent secrets are stretched separately and XORed:
//
//   k_password = PBKDF2-SHA256(password, salt', 650k iterations)   — slow, user-chosen
//   k_secret   = HKDF-SHA256(secretKey, salt=email, info=purpose)  — fast, full-entropy
//   AUK        = k_password XOR k_secret
//
// XOR is the right combiner: if either input is uniformly random and unknown,
// the output is uniformly random and unknown. So the derived key is at least
// as strong as the Secret Key (~132 bits) regardless of password quality —
// an attacker with the server's database cannot brute-force passwords because
// every candidate password produces a plausible-looking key.
//
// The PBKDF2 salt is itself derived from a random per-account salt plus the
// email via HKDF, so two users with the same password never share PBKDF2 work.
//
// The same construction with a different `info` string derives SRP-x, keeping
// the authentication secret cryptographically independent of the encryption
// key even though both come from the same two inputs.

import { utf8, xorBytes } from "./encoding";

export const PBKDF2_ITERATIONS = 650_000;

const PURPOSE_AUK = "finch/2skd/auk/v1";
const PURPOSE_SRP_X = "finch/2skd/srp-x/v1";
const PURPOSE_PBKDF2_SALT = "finch/pbkdf2-salt/v1";

export interface TwoSkdParams {
  email: string; // lowercased account identifier
  password: string;
  secretKey: string; // canonical "F1-…" form
  accountSalt: Uint8Array; // 16 random bytes, generated at signup, stored server-side
  iterations?: number; // test hook; production always uses PBKDF2_ITERATIONS
}

async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBytes: number,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: utf8(info) as BufferSource },
    key,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

async function pbkdf2Sha256(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  // NFKD normalization so the same password typed on different keyboards/OSes
  // (composed vs decomposed accents) derives the same key.
  const key = await crypto.subtle.importKey(
    "raw",
    utf8(password.normalize("NFKD")) as BufferSource,
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

async function derive2skd(
  params: TwoSkdParams,
  purpose: string,
): Promise<Uint8Array> {
  const { email, password, secretKey, accountSalt } = params;
  const iterations = params.iterations ?? PBKDF2_ITERATIONS;

  const pbkdf2Salt = await hkdfSha256(
    accountSalt,
    utf8(email.toLowerCase()),
    PURPOSE_PBKDF2_SALT,
    32,
  );
  const kPassword = await pbkdf2Sha256(password, pbkdf2Salt, iterations);
  const kSecret = await hkdfSha256(
    utf8(secretKey),
    utf8(email.toLowerCase()),
    purpose,
    32,
  );
  return xorBytes(kPassword, kSecret);
}

/** Account Unlock Key: 32 bytes, used only to wrap/unwrap the vault key. */
export async function deriveAuk(params: TwoSkdParams): Promise<CryptoKey> {
  const raw = await derive2skd(params, PURPOSE_AUK);
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/** SRP private value x, as raw bytes. Independent of the AUK by HKDF domain separation. */
export async function deriveSrpX(params: TwoSkdParams): Promise<Uint8Array> {
  return derive2skd(params, PURPOSE_SRP_X);
}
