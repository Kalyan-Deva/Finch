import { describe, expect, it } from "vitest";
import { randomBytes, utf8 } from "../crypto/encoding";
import { deriveSrpX } from "../crypto/kdf";
import {
  clientEphemeral,
  clientSession,
  computeVerifier,
  serverEphemeral,
  serverSession,
  verifyServerProof,
} from "./srp";
import { N } from "./params";

const account = {
  email: "kalyan@example.com",
  password: "correct horse battery staple",
  secretKey: "F1-ABCDEF-GHJKMN-PQRST-VWXYZ-23456",
  accountSalt: utf8("0123456789abcdef"),
  iterations: 1_000,
};

async function register() {
  const x = await deriveSrpX(account);
  const salt = randomBytes(16); // SRP salt, stored server-side
  const v = computeVerifier(x);
  return { x, salt, v };
}

describe("SRP-6a handshake", () => {
  it("completes a full mutual authentication round-trip", async () => {
    const { x, salt, v } = await register();

    // Client → server: email, A
    const cEph = clientEphemeral();
    // Server → client: salt, B (server keeps b in its pending-login table)
    const sEph = await serverEphemeral(v);

    // Client computes session + proof M1
    const cSession = await clientSession(account.email, x, cEph, salt, sEph.B);
    // Server verifies M1, answers with M2
    const sSession = await serverSession(account.email, v, salt, cEph.A, sEph, cSession.M1);

    expect(sSession).not.toBeNull();
    expect(sSession!.K).toEqual(cSession.K); // both derived the same key, never transmitted
    expect(verifyServerProof(cSession, sSession!.M2)).toBe(true);
  });

  it("rejects a wrong password", async () => {
    const { salt, v } = await register();
    const wrongX = await deriveSrpX({ ...account, password: "wrong password" });

    const cEph = clientEphemeral();
    const sEph = await serverEphemeral(v);
    const cSession = await clientSession(account.email, wrongX, cEph, salt, sEph.B);
    const sSession = await serverSession(account.email, v, salt, cEph.A, sEph, cSession.M1);

    expect(sSession).toBeNull();
  });

  it("rejects a wrong secret key even with the right password", async () => {
    const { salt, v } = await register();
    const wrongX = await deriveSrpX({
      ...account,
      secretKey: "F1-ABCDEF-GHJKMN-PQRST-VWXYZ-23457",
    });

    const cEph = clientEphemeral();
    const sEph = await serverEphemeral(v);
    const cSession = await clientSession(account.email, wrongX, cEph, salt, sEph.B);
    const sSession = await serverSession(account.email, v, salt, cEph.A, sEph, cSession.M1);

    expect(sSession).toBeNull();
  });

  it("client rejects an imposter server that doesn't know the verifier", async () => {
    const { x, salt } = await register();
    const imposterV = computeVerifier(randomBytes(32)); // phisher guessing v

    const cEph = clientEphemeral();
    const sEph = await serverEphemeral(imposterV);
    const cSession = await clientSession(account.email, x, cEph, salt, sEph.B);
    const sSession = await serverSession(account.email, imposterV, salt, cEph.A, sEph, cSession.M1);

    // The imposter can't even validate M1 (it needs the real v to reach K)…
    expect(sSession).toBeNull();
    // …and any M2 it fabricates fails the client's check.
    expect(verifyServerProof(cSession, randomBytes(32))).toBe(false);
  });

  it("server rejects the malicious A = 0 / A = N attack", async () => {
    const { x, salt, v } = await register();
    const sEph = await serverEphemeral(v);

    for (const A of [0n, N, 2n * N]) {
      const forged = { a: 1n, A };
      const cSession = await clientSession(account.email, x, forged, salt, sEph.B).catch(
        () => null,
      );
      const M1 = cSession?.M1 ?? randomBytes(32);
      expect(await serverSession(account.email, v, salt, A, sEph, M1)).toBeNull();
    }
  });

  it("client rejects the malicious B = 0 attack", async () => {
    const { x, salt } = await register();
    const cEph = clientEphemeral();
    await expect(clientSession(account.email, x, cEph, salt, 0n)).rejects.toThrow(
      /Illegal server ephemeral/,
    );
  });

  it("produces a fresh session key every login", async () => {
    const { x, salt, v } = await register();
    const keys: string[] = [];
    for (let i = 0; i < 3; i++) {
      const cEph = clientEphemeral();
      const sEph = await serverEphemeral(v);
      const cSession = await clientSession(account.email, x, cEph, salt, sEph.B);
      keys.push(Buffer.from(cSession.K).toString("hex"));
    }
    expect(new Set(keys).size).toBe(3);
  });
});
