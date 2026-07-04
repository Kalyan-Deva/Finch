// The Secret Key — the second secret in Finch's two-secret key derivation,
// modeled on 1Password's Secret Key (their format: A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX).
//
// It is generated on the device at signup, printed on the Emergency Kit, and
// NEVER sent to the server in any form. Its job is to guarantee that data
// encryption keys have full-strength entropy even if the account password is
// weak: a breached server cannot mount an offline guessing attack because
// candidate passwords alone are not enough to derive anything.

import { randomBytes } from "./encoding";

export const SECRET_KEY_VERSION = "F1";

// 1Password's alphabet: unambiguous uppercase letters and digits
// (no 0/1/I/L/O/U), so the key survives being read aloud or retyped from paper.
const ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

// 6-6-5-5-5 groups = 27 chars from a 30-char alphabet ≈ 132 bits of entropy.
const GROUPS = [6, 6, 5, 5, 5];

export function generateSecretKey(): string {
  const body = GROUPS.map((len) => {
    let group = "";
    while (group.length < len) {
      // Rejection sampling to avoid modulo bias: 30 doesn't divide 256.
      const [byte] = randomBytes(1);
      if (byte < 240) group += ALPHABET[byte % ALPHABET.length];
    }
    return group;
  });
  return [SECRET_KEY_VERSION, ...body].join("-");
}

/**
 * Normalize user input: uppercase, strip separators/whitespace, restore
 * canonical grouping. Returns null if the result isn't a valid key.
 */
export function normalizeSecretKey(input: string): string | null {
  const stripped = input.toUpperCase().replace(/[\s-]/g, "");
  const expectedLen =
    SECRET_KEY_VERSION.length + GROUPS.reduce((a, b) => a + b, 0);
  if (stripped.length !== expectedLen) return null;
  if (!stripped.startsWith(SECRET_KEY_VERSION)) return null;
  const body = stripped.slice(SECRET_KEY_VERSION.length);
  for (const ch of body) {
    if (!ALPHABET.includes(ch)) return null;
  }
  const groups: string[] = [];
  let off = 0;
  for (const len of GROUPS) {
    groups.push(body.slice(off, off + len));
    off += len;
  }
  return [SECRET_KEY_VERSION, ...groups].join("-");
}
