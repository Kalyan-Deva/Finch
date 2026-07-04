// Integration test: drives the real route handlers end-to-end against an
// in-memory SQLite database, acting as a faithful client — signup, SRP login,
// push ciphertext, pull from a "new device", decrypt.

import { beforeAll, describe, expect, it } from "vitest";

process.env.FINCH_DB = ":memory:";

import { POST as signup } from "@/app/api/signup/route";
import { POST as srpStart } from "@/app/api/srp/start/route";
import { POST as srpVerify } from "@/app/api/srp/verify/route";
import { GET as pullVault } from "@/app/api/vault/route";
import { POST as pushItems } from "@/app/api/vault/items/route";

import type { SrpStartResponse, SrpVerifyResponse, VaultResponse } from "@/lib/api-types";
import {
  fromBase64url,
  randomBytes,
  toBase64url,
  utf8,
} from "@/lib/crypto/encoding";
import { deriveAuk, deriveSrpX } from "@/lib/crypto/kdf";
import {
  decryptItem,
  encryptItem,
  generateVaultKey,
  unwrapVaultKey,
  wrapVaultKey,
} from "@/lib/crypto/vault";
import {
  clientEphemeral,
  clientSession,
  computeVerifier,
  verifyServerProof,
} from "@/lib/srp/srp";

const email = "kalyan@example.com";
const password = "correct horse battery staple";
const secretKey = "F1-ABCDEF-GHJKMN-PQRST-VWXYZ-23456";
const iterations = 1_000;

const accountSalt = randomBytes(16);
const kdfParams = { email, password, secretKey, accountSalt, iterations };

function post(handler: (r: Request) => Promise<Response>, body: unknown, token?: string) {
  return handler(
    new Request("http://finch.test/api", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    }),
  );
}

async function login(): Promise<string> {
  const eph = clientEphemeral();
  const startRes = await post(srpStart, { email, A: eph.A.toString(16) });
  expect(startRes.status).toBe(200);
  const start = (await startRes.json()) as SrpStartResponse;

  const x = await deriveSrpX({ ...kdfParams, accountSalt: fromBase64url(start.accountSalt) });
  const session = await clientSession(
    email,
    x,
    eph,
    fromBase64url(start.srpSalt),
    BigInt("0x" + start.B),
  );
  const verifyRes = await post(srpVerify, {
    loginId: start.loginId,
    M1: toBase64url(session.M1),
  });
  expect(verifyRes.status).toBe(200);
  const verify = (await verifyRes.json()) as SrpVerifyResponse;
  // Mutual auth: the client checks the server's proof before trusting it.
  expect(verifyServerProof(session, fromBase64url(verify.M2))).toBe(true);
  return verify.sessionToken;
}

describe("Finch API end-to-end", () => {
  const vaultKeyRaw = new Uint8Array(32);

  beforeAll(async () => {
    vaultKeyRaw.set(await generateVaultKey());
  });

  it("signs up with only public params + ciphertext", async () => {
    const auk = await deriveAuk(kdfParams);
    const keyset = await wrapVaultKey(auk, vaultKeyRaw);
    const x = await deriveSrpX(kdfParams);

    const res = await post(signup, {
      email,
      accountSalt: toBase64url(accountSalt),
      srpSalt: toBase64url(randomBytes(16)),
      srpVerifier: computeVerifier(x).toString(16),
      keyset,
    });
    expect(res.status).toBe(201);
  });

  it("rejects duplicate signup", async () => {
    const res = await post(signup, {
      email,
      accountSalt: toBase64url(accountSalt),
      srpSalt: toBase64url(randomBytes(16)),
      srpVerifier: "ab12",
      keyset: { alg: "A256GCM", iv: "x", ct: "x", aad: "x" },
    });
    expect(res.status).toBe(409);
  });

  it("completes SRP login and issues a session", async () => {
    const token = await login();
    expect(token.length).toBeGreaterThan(20);
  });

  it("rejects wrong password with a generic 401", async () => {
    const eph = clientEphemeral();
    const start = (await (
      await post(srpStart, { email, A: eph.A.toString(16) })
    ).json()) as SrpStartResponse;
    const badX = await deriveSrpX({
      ...kdfParams,
      password: "wrong",
      accountSalt: fromBase64url(start.accountSalt),
    });
    const session = await clientSession(
      email,
      badX,
      eph,
      fromBase64url(start.srpSalt),
      BigInt("0x" + start.B),
    );
    const res = await post(srpVerify, {
      loginId: start.loginId,
      M1: toBase64url(session.M1),
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "Authentication failed" });
  });

  it("answers /srp/start for unknown emails too (no user enumeration)", async () => {
    const eph = clientEphemeral();
    const res = await post(srpStart, { email: "ghost@example.com", A: eph.A.toString(16) });
    expect(res.status).toBe(200);
    const body = (await res.json()) as SrpStartResponse;
    expect(body.B.length).toBeGreaterThan(0);
    expect(body.srpSalt.length).toBeGreaterThan(0);
  });

  it("refuses vault access without a session", async () => {
    const res = await pullVault(new Request("http://finch.test/api/vault"));
    expect(res.status).toBe(401);
  });

  it("pushes ciphertext and pulls it back on a 'new device'", async () => {
    const token = await login();

    // Device 1: encrypt and push
    const auk = await deriveAuk(kdfParams);
    const itemId = crypto.randomUUID();
    const payload = { type: "login", title: "GitHub", username: "kalyan", password: "hunter2" };
    const vaultKey = await unwrapVaultKey(auk, await wrapVaultKey(auk, vaultKeyRaw));
    const blob = await encryptItem(vaultKey, itemId, payload);

    const pushRes = await post(pushItems, { items: [{ id: itemId, blob, version: 0, deleted: false }] }, token);
    expect(pushRes.status).toBe(200);

    // "New device": fresh SRP login, pull, unwrap keyset with password+SecretKey, decrypt
    const token2 = await login();
    const pullRes = await pullVault(
      new Request("http://finch.test/api/vault", {
        headers: { authorization: `Bearer ${token2}` },
      }),
    );
    expect(pullRes.status).toBe(200);
    const vault = (await pullRes.json()) as VaultResponse;
    expect(vault.items).toHaveLength(1);

    // Sanity: what the server stored is not plaintext.
    expect(JSON.stringify(vault.items[0].blob)).not.toContain("hunter2");

    const auk2 = await deriveAuk(kdfParams);
    const vaultKey2 = await unwrapVaultKey(auk2, vault.keyset);
    const decrypted = await decryptItem(vaultKey2, vault.items[0].id, vault.items[0].blob);
    expect(decrypted).toEqual(payload);
  });

  it("bumps versions on update and honors tombstones", async () => {
    const token = await login();
    const auk = await deriveAuk(kdfParams);
    const vaultKey = await unwrapVaultKey(auk, await wrapVaultKey(auk, vaultKeyRaw));
    const itemId = crypto.randomUUID();
    const blob = await encryptItem(vaultKey, itemId, { title: "Temp" });

    const push1 = await (await post(pushItems, { items: [{ id: itemId, blob, version: 0, deleted: false }] }, token)).json();
    expect(push1.items[0].version).toBe(1);
    const push2 = await (await post(pushItems, { items: [{ id: itemId, blob, version: 1, deleted: true }] }, token)).json();
    expect(push2.items[0].version).toBe(2);
    expect(push2.items[0].deleted).toBe(true);
  });
});
