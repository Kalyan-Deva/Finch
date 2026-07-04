// POST /api/srp/start — first flight of the SRP handshake.
// In:  { email, A }        Out: { loginId, accountSalt, srpSalt, B }
//
// Anti-enumeration: unknown emails get a deterministic fake response
// (HMAC-derived salts, random B) instead of a 404, so an attacker probing
// /srp/start can't distinguish "no such account" from "wrong credentials" —
// both die at /srp/verify with the same generic 401.

import type { SrpStartRequest, SrpStartResponse } from "@/lib/api-types";
import {
  bytesToBigInt,
  randomBytes,
  toBase64url,
  utf8,
} from "@/lib/crypto/encoding";
import { serverEphemeral } from "@/lib/srp/srp";
import { getDb } from "@/lib/server/db";

const PENDING_LOGIN_TTL_MS = 2 * 60 * 1000;

// Per-process secret for fake-salt derivation. Restarting the server changes
// fake salts but not real ones; fine for a demo, noted in SECURITY.md.
const enumerationKey = randomBytes(32);

async function fakeSalt(email: string, label: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enumerationKey as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, utf8(`${label}:${email}`) as BufferSource);
  return toBase64url(new Uint8Array(mac).slice(0, 16));
}

export async function POST(request: Request) {
  let body: SrpStartRequest;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON" }, { status: 400 });
  }
  const email = (body.email ?? "").toLowerCase();
  if (!email || !/^[0-9a-f]+$/.test(body.A ?? "")) {
    return Response.json({ error: "Invalid request" }, { status: 400 });
  }

  const db = getDb();
  db.prepare("DELETE FROM pending_logins WHERE created_at < ?").run(
    Date.now() - PENDING_LOGIN_TTL_MS,
  );

  const user = db
    .prepare("SELECT account_salt, srp_salt, srp_verifier FROM users WHERE email = ?")
    .get(email) as
    | { account_salt: string; srp_salt: string; srp_verifier: string }
    | undefined;

  const loginId = toBase64url(randomBytes(16));

  if (!user) {
    // Fake but stable-per-email response; loginId is never persisted, so
    // /srp/verify will fail with the same 401 as a bad password.
    const B = await serverEphemeral(bytesToBigInt(randomBytes(256)));
    const res: SrpStartResponse = {
      loginId,
      accountSalt: await fakeSalt(email, "account"),
      srpSalt: await fakeSalt(email, "srp"),
      B: B.B.toString(16),
    };
    return Response.json(res);
  }

  const v = BigInt("0x" + user.srp_verifier);
  const eph = await serverEphemeral(v);
  db.prepare(
    "INSERT INTO pending_logins (id, email, a_pub, b_secret, b_pub, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(loginId, email, body.A, eph.b.toString(16), eph.B.toString(16), Date.now());

  const res: SrpStartResponse = {
    loginId,
    accountSalt: user.account_salt,
    srpSalt: user.srp_salt,
    B: eph.B.toString(16),
  };
  return Response.json(res);
}
