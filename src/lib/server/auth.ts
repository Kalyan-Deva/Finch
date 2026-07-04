// Session issuance and verification.
//
// After a successful SRP handshake the server issues a random bearer token.
// Only SHA-256(token) is stored — a database leak doesn't yield usable
// sessions. (Real 1Password goes further and MACs every request body with
// the SRP session key K; documented as a known simplification.)

import { randomBytes, toBase64url, toHex, utf8 } from "../crypto/encoding";
import { getDb } from "./db";

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", utf8(token) as BufferSource);
  return toHex(new Uint8Array(digest));
}

export async function createSession(userId: number): Promise<string> {
  const token = toBase64url(randomBytes(32));
  const now = Date.now();
  getDb()
    .prepare(
      "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .run(await hashToken(token), userId, now, now + SESSION_TTL_MS);
  return token;
}

/** Returns the authenticated user id, or null. */
export async function authenticate(request: Request): Promise<number | null> {
  const header = request.headers.get("authorization");
  if (!header?.startsWith("Bearer ")) return null;
  const row = getDb()
    .prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?")
    .get(await hashToken(header.slice(7))) as
    | { user_id: number; expires_at: number }
    | undefined;
  if (!row || row.expires_at < Date.now()) return null;
  return row.user_id;
}
