# Finch

A zero-knowledge password manager built on **1Password's security
architecture**, implemented from the whitepaper as a deep-dive study project.

<p>
  <em>Two-secret key derivation · wrapped key hierarchy · SRP-6a mutual auth ·
  ciphertext-only sync · Emergency Kit · Watchtower-style audit</em>
</p>

## What it demonstrates

| 1Password concept | Finch implementation |
| --- | --- |
| Secret Key (`A3-…`) | 27-char `F1-…` key, ~132 bits, generated on-device, never sent to the server |
| 2SKD | `PBKDF2-SHA256(password, 650k) ⊕ HKDF(SecretKey)` → Account Unlock Key |
| Key hierarchy | AUK wraps a random vault key; items encrypted AES-256-GCM with AAD binding |
| SRP-6a auth | Shared TS implementation (RFC 5054, 2048-bit); password never leaves the browser, mutual proofs M1/M2 |
| Zero-knowledge server | Next.js route handlers + SQLite storing only salts, verifiers, and ciphertext |
| Emergency Kit | Printable card with email + Secret Key at signup |
| Watchtower | Reused/weak (zxcvbn) + breached via HIBP k-anonymity range API |
| Generator | Rejection-sampled CSPRNG passwords & passphrases with honest entropy math |

The full analysis — including what a server breach yields and the deliberate
gaps vs. real 1Password — is in [SECURITY.md](SECURITY.md).

## Run it

```bash
npm install
npm run dev        # http://localhost:3000
npm test           # 38 tests: crypto, SRP attacks, API end-to-end
```

Create an account, save the Emergency Kit, add items — then open DevTools →
Network and inspect `/api/vault`: everything the server ever sees is
AES-256-GCM ciphertext. To test the new-device flow, "Erase this device" from
the lock screen and sign back in with your Secret Key.

## Layout

```
src/lib/crypto/     encoding, Secret Key, 2SKD (kdf.ts), vault key hierarchy
src/lib/srp/        SRP-6a shared by browser + server, params (RFC 5054)
src/lib/server/     SQLite schema (= the breach inventory), sessions
src/app/api/        signup, srp/start, srp/verify, vault, vault/items
src/lib/client/     Dexie ciphertext store, api client, vault controller
src/components/     onboarding/kit/unlock/vault/generator/watchtower UI
docs/plans/         design doc
```

Built with Next.js 16, TypeScript, WebCrypto, Dexie, better-sqlite3.
Study project — see SECURITY.md before trusting it with real secrets (don't).
