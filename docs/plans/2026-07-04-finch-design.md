# Finch — Design Document

**Date:** 2026-07-04
**Purpose:** A mini password manager built on 1Password's security architecture, as interview preparation for a security engineering role at 1Password. The goal is deep understanding: every design decision here mirrors (or deliberately simplifies) a decision 1Password made, and the writeup explains why.

## Goals

- Implement 1Password's core security model faithfully enough to discuss it fluently:
  two-secret key derivation (2SKD), a wrapped-key hierarchy, zero-knowledge sync, and SRP authentication.
- Fully working end-to-end: signup → Emergency Kit → unlock → item CRUD → sync → audit.
- Every security decision documented in `SECURITY.md` with a threat model.

## Non-goals

- Production use. No browser extension, no autofill, no multi-device conflict resolution, no account recovery, no sharing (v1).

## Architecture

One Next.js 16 repo (App Router, TypeScript, Tailwind v4), two trust domains:

### Client (browser) — trusted with secrets
- **Secret Key**: 27 random chars (~132 bits), formatted `F1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX` (F1 = "Finch v1", mirrors 1Password's `A3` prefix). Generated at signup via `crypto.getRandomValues`, never sent to the server, stored device-side, re-entered on new devices.
- **2SKD**: `AUK = HKDF(secretKey, salt=email) XOR PBKDF2-SHA256(password, salt=serverSalt, 650k iters)`. Both secrets required; a server breach + weak password yields nothing without the Secret Key.
- **Key hierarchy**: AUK (AES-256) wraps the **vault key**; the vault key encrypts items with AES-256-GCM. Rewrapping ≪ re-encrypting: password change touches one blob.
- **SRP-x**: also derived via 2SKD (separate HKDF info/purpose), so the SRP verifier is useless without both secrets too.
- **Local storage**: Dexie/IndexedDB holds only ciphertext + public metadata. Decrypted items live in React state only; auto-lock wipes them.

### Server (Next.js route handlers + better-sqlite3) — untrusted with secrets
- Stores: email, SRP salt + verifier, PBKDF2 salt, the AUK-wrapped vault key blob, and versioned item ciphertext blobs.
- **SRP-6a** (RFC 5054, 2048-bit group, SHA-256, pure-TS BigInt implementation shared with the client): password-equivalent material never leaves the browser; server issues an opaque session token after mutual proof (M1/M2).
- Sync API: push/pull opaque blobs keyed by item UUID + version. Server cannot distinguish a login item from a note.

## Feature scope (v1)

1. Signup: generate Secret Key, derive keys, register SRP verifier, printable Emergency Kit.
2. Unlock/lock, with auto-lock timer.
3. Item CRUD: logins + secure notes.
4. Sync to server (manual + on-save), provable ciphertext-only via DevTools.
5. Sign in on a "new device" (fresh browser profile): email + password + Secret Key bootstraps the vault from the server.
6. Generator: random password + EFF-style passphrase.
7. Watchtower-lite: reused / weak (zxcvbn-ts) / breached (HIBP k-anonymity range API).

## Testing

- Vitest unit tests: 2SKD vectors, wrap/unwrap round-trip, item encrypt/decrypt, full SRP client↔server handshake (both proofs), tamper cases (wrong password, wrong Secret Key, corrupted ciphertext must fail).
- Live verification via browser preview: full user journey + network-tab proof that only ciphertext leaves the client.

## Milestones

1. Scaffold + design doc (this commit)
2. Crypto core + tests
3. SRP + tests
4. Sync server
5. Client vault + unlock flow
6. UI (onboarding, Emergency Kit, vault)
7. Generator + Watchtower
8. SECURITY.md threat model + live verification
