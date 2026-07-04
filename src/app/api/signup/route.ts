// POST /api/signup — create an account.
//
// Note what the client does NOT send: the password, the Secret Key, x, or
// any key. It registers public salts, the SRP verifier, and one ciphertext
// (the wrapped vault key). Signup is the moment a zero-knowledge design is
// won or lost — 1Password's enrollment works the same way.

import type { SignupRequest } from "@/lib/api-types";
import { getDb } from "@/lib/server/db";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export async function POST(request: Request) {
  let body: SignupRequest;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const { email, accountSalt, srpSalt, srpVerifier, keyset } = body;
  if (
    !EMAIL_RE.test(email ?? "") ||
    typeof accountSalt !== "string" ||
    typeof srpSalt !== "string" ||
    typeof srpVerifier !== "string" ||
    !/^[0-9a-f]+$/.test(srpVerifier) ||
    typeof keyset?.ct !== "string"
  ) {
    return Response.json({ error: "Invalid signup payload" }, { status: 400 });
  }

  try {
    getDb()
      .prepare(
        `INSERT INTO users (email, account_salt, srp_salt, srp_verifier, keyset)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(email.toLowerCase(), accountSalt, srpSalt, srpVerifier, JSON.stringify(keyset));
  } catch (e) {
    if ((e as { code?: string }).code === "SQLITE_CONSTRAINT_UNIQUE") {
      return Response.json({ error: "Account already exists" }, { status: 409 });
    }
    throw e;
  }
  return Response.json({ ok: true }, { status: 201 });
}
