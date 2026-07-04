// POST /api/srp/verify — second flight of the SRP handshake.
// In:  { loginId, M1 }     Out: { M2, sessionToken } or a generic 401.
//
// Every failure path returns the identical 401 body: wrong password, wrong
// Secret Key, unknown email, expired loginId — indistinguishable on purpose.

import type { SrpVerifyRequest, SrpVerifyResponse } from "@/lib/api-types";
import { fromBase64url, toBase64url } from "@/lib/crypto/encoding";
import { serverSession } from "@/lib/srp/srp";
import { createSession } from "@/lib/server/auth";
import { getDb } from "@/lib/server/db";

function unauthorized() {
  return Response.json({ error: "Authentication failed" }, { status: 401 });
}

export async function POST(request: Request) {
  let body: SrpVerifyRequest;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON" }, { status: 400 });
  }
  if (typeof body.loginId !== "string" || typeof body.M1 !== "string") {
    return Response.json({ error: "Invalid request" }, { status: 400 });
  }

  const db = getDb();
  const pending = db
    .prepare("SELECT email, a_pub, b_secret, b_pub FROM pending_logins WHERE id = ?")
    .get(body.loginId) as
    | { email: string; a_pub: string; b_secret: string; b_pub: string }
    | undefined;
  // Single-use: consume the pending login whether or not verification succeeds.
  db.prepare("DELETE FROM pending_logins WHERE id = ?").run(body.loginId);
  if (!pending) return unauthorized();

  const user = db
    .prepare("SELECT id, srp_salt, srp_verifier FROM users WHERE email = ?")
    .get(pending.email) as { id: number; srp_salt: string; srp_verifier: string } | undefined;
  if (!user) return unauthorized();

  const session = await serverSession(
    pending.email,
    BigInt("0x" + user.srp_verifier),
    fromBase64url(user.srp_salt),
    BigInt("0x" + pending.a_pub),
    { b: BigInt("0x" + pending.b_secret), B: BigInt("0x" + pending.b_pub) },
    fromBase64url(body.M1),
  );
  if (!session) return unauthorized();

  const res: SrpVerifyResponse = {
    M2: toBase64url(session.M2),
    sessionToken: await createSession(user.id),
  };
  return Response.json(res);
}
