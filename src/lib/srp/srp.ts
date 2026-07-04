// SRP-6a (RFC 5054 / RFC 2945 style), pure TypeScript over BigInt + WebCrypto.
//
// Why SRP instead of "send the password over TLS and hash it server-side"?
//   - The server NEVER sees password-equivalent material — not at signup, not
//     at login. It stores a verifier v = g^x; x itself never leaves the client.
//   - Compromising the server's database does not directly enable login: the
//     verifier lets you *check* guesses, not *make* them for free — and in
//     Finch x comes from 2SKD, so guessing also requires the Secret Key.
//   - Mutual authentication: the client proves knowledge of x (M1), the
//     server proves it holds v (M2). A phishing server that doesn't know v
//     can't fake M2.
//   - The negotiated session key K is never transmitted — both sides derive
//     it independently, so it doubles as proof-of-possession material.
//
// This implementation is shared verbatim by the browser client and the Node
// server (both have WebCrypto + BigInt), which eliminates the classic SRP
// footgun: two implementations disagreeing on padding/hash-input details.
//
// Notation follows the RFCs: N, g group params; x private key; v = g^x
// verifier; a/A client ephemeral; b/B server ephemeral; u scrambler;
// S shared secret; K = H(S) session key; M1/M2 proofs.

import {
  bigIntToBytes,
  bytesToBigInt,
  concatBytes,
  randomBytes,
  timingSafeEqual,
  utf8,
  xorBytes,
} from "../crypto/encoding";
import { g, N, N_BYTES } from "./params";

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/** PAD(x): left-pad to the byte length of N, per RFC 5054. */
function pad(v: bigint): Uint8Array {
  return bigIntToBytes(v, N_BYTES);
}

/** k = H(N || PAD(g)) — the SRP-6a multiplier. */
async function multiplierK(): Promise<bigint> {
  return bytesToBigInt(await sha256(concatBytes(pad(N), pad(g))));
}

/** u = H(PAD(A) || PAD(B)) — the random scrambling parameter. */
async function scramblerU(A: bigint, B: bigint): Promise<bigint> {
  return bytesToBigInt(await sha256(concatBytes(pad(A), pad(B))));
}

/** v = g^x mod N. Registered with the server once at signup. */
export function computeVerifier(xBytes: Uint8Array): bigint {
  return modPow(g, bytesToBigInt(xBytes), N);
}

/**
 * M1 = H( H(N) xor H(g) || H(email) || salt || PAD(A) || PAD(B) || K )
 * Binds the proof to the group, identity, salt, both ephemerals and the key.
 */
async function proofM1(
  email: string,
  salt: Uint8Array,
  A: bigint,
  B: bigint,
  K: Uint8Array,
): Promise<Uint8Array> {
  const hN = await sha256(pad(N));
  const hg = await sha256(pad(g));
  const hEmail = await sha256(utf8(email.toLowerCase()));
  return sha256(concatBytes(xorBytes(hN, hg), hEmail, salt, pad(A), pad(B), K));
}

/** M2 = H( PAD(A) || M1 || K ) — the server's answering proof. */
async function proofM2(A: bigint, M1: Uint8Array, K: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(pad(A), M1, K));
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

export interface ClientEphemeral {
  a: bigint; // secret — never leaves the client
  A: bigint; // public — sent to the server
}

export function clientEphemeral(): ClientEphemeral {
  // 256-bit random exponent is ample for a 2048-bit group (≥ 2×128-bit security).
  const a = bytesToBigInt(randomBytes(32));
  return { a, A: modPow(g, a, N) };
}

export interface ClientSession {
  K: Uint8Array; // session key (never transmitted)
  M1: Uint8Array; // client proof (transmitted)
  expectedM2: Uint8Array; // what the server must answer with
}

/**
 * Complete the client side of the handshake given the server's B and salt.
 * Throws if B is illegal (B mod N == 0 ⇒ a malicious server trying to force
 * a predictable session key).
 */
export async function clientSession(
  email: string,
  xBytes: Uint8Array,
  eph: ClientEphemeral,
  saltBytes: Uint8Array,
  Bvalue: bigint,
): Promise<ClientSession> {
  if (Bvalue % N === 0n) throw new Error("Illegal server ephemeral B");
  const x = bytesToBigInt(xBytes);
  const k = await multiplierK();
  const u = await scramblerU(eph.A, Bvalue);
  if (u === 0n) throw new Error("Scrambler u must not be zero");

  // S = (B - k * g^x) ^ (a + u * x) mod N
  const gx = modPow(g, x, N);
  const base = (((Bvalue - ((k * gx) % N)) % N) + N) % N;
  const S = modPow(base, eph.a + u * x, N);
  const K = await sha256(pad(S));
  const M1 = await proofM1(email, saltBytes, eph.A, Bvalue, K);
  const expectedM2 = await proofM2(eph.A, M1, K);
  return { K, M1, expectedM2 };
}

export function verifyServerProof(session: ClientSession, M2: Uint8Array): boolean {
  return timingSafeEqual(session.expectedM2, M2);
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

export interface ServerEphemeral {
  b: bigint; // secret — kept in the pending-login table
  B: bigint; // public — sent to the client
}

export async function serverEphemeral(v: bigint): Promise<ServerEphemeral> {
  const k = await multiplierK();
  const b = bytesToBigInt(randomBytes(32));
  // B = k*v + g^b mod N — blinded by the verifier so eavesdroppers can't
  // distinguish it from random, and can't precompute against g^b alone.
  const B = ((k * v) % N + modPow(g, b, N)) % N;
  return { b, B };
}

export interface ServerSession {
  K: Uint8Array;
  M2: Uint8Array;
}

/**
 * Verify the client's proof M1 and, if valid, return the session key and the
 * answering proof M2. Returns null on any failure — callers must treat that
 * as an authentication failure with no detail leaked to the client.
 */
export async function serverSession(
  email: string,
  v: bigint,
  saltBytes: Uint8Array,
  Avalue: bigint,
  eph: ServerEphemeral,
  clientM1: Uint8Array,
): Promise<ServerSession | null> {
  if (Avalue % N === 0n) return null; // illegal A ⇒ attacker forcing S = 0
  const u = await scramblerU(Avalue, eph.B);
  if (u === 0n) return null;

  // S = (A * v^u) ^ b mod N
  const S = modPow((Avalue * modPow(v, u, N)) % N, eph.b, N);
  const K = await sha256(pad(S));
  const expectedM1 = await proofM1(email, saltBytes, Avalue, eph.B, K);
  if (!timingSafeEqual(expectedM1, clientM1)) return null;
  return { K, M2: await proofM2(Avalue, expectedM1, K) };
}
