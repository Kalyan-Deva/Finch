# Finch Security Design & Threat Model

Finch is a study implementation of 1Password's security architecture, built to
understand *why* each mechanism exists. This document is the analysis: what
protects what, against whom, and where Finch deliberately falls short of the
real thing.

## The two questions every password manager must answer

1. **What happens when the server is breached?** (it eventually is)
2. **What happens when a device is stolen?**

Finch's whole design is an answer to these. Every mechanism below maps to one
of them.

## Secrets and keys

| Secret | Where it lives | Never goes to |
| --- | --- | --- |
| Master password | User's head; function arguments during unlock | Disk, network, server — not even hashed |
| Secret Key (`F1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`, ~132 bits) | Device (IndexedDB) + printed Emergency Kit | Server, in any form |
| AUK (Account Unlock Key) | Derived in memory at unlock | Anywhere — recomputed each time |
| SRP-x / verifier | x derived in memory; verifier `v = g^x` on server | x never leaves the client |
| Vault key | Random 32 bytes; stored AES-GCM-wrapped under the AUK | Anywhere in plaintext |
| Item plaintext | React state while unlocked | Dexie, network, server — ciphertext only |

## Two-Secret Key Derivation (2SKD)

```
salt'      = HKDF(accountSalt, salt=email, info="finch/pbkdf2-salt/v1")
k_password = PBKDF2-SHA256(NFKD(password), salt', 650_000 iterations)
k_secret   = HKDF-SHA256(SecretKey, salt=email, info=purpose)
key        = k_password ⊕ k_secret
```

Purpose strings domain-separate the AUK (`finch/2skd/auk/v1`) from SRP-x
(`finch/2skd/srp-x/v1`): two unrelatable keys from the same inputs.

**Why XOR two stretched secrets?** Because they fail independently:

- *Server breach:* the attacker gets salts, an SRP verifier, and ciphertext.
  Candidate master passwords cannot be tested — every guess still misses the
  ~132-bit Secret Key, which exists only on user devices and paper. This kills
  the classic "crack the vault dump offline" attack that plain
  password-derived encryption (and early LastPass) suffers from.
- *Device theft (locked):* the attacker gets the Secret Key and ciphertext,
  but not the password. PBKDF2-650k makes guessing slow; a strong master
  password makes it hopeless. (1Password accepts this asymmetry: the Secret
  Key is explicitly *not* a defense against a compromised device, it's a
  defense against everyone else's data on a breached server.)
- *Both leaked:* game over — as with 1Password. The design goal is that it
  takes both.

## Key hierarchy

```
password + SecretKey ──2SKD──▶ AUK ──wraps──▶ vault key ──encrypts──▶ items
```

The AUK encrypts exactly one thing: the 32-byte vault key. Why not encrypt
items directly with the AUK?

- **Password change** = rewrap one blob, not re-encrypt N items.
- **Future sharing** = wrap the same vault key to another user's public key;
  items untouched. This is precisely why 1Password has vault keys.
- **Minimal exposure**: the password-derived key touches one ciphertext.

All encryption is AES-256-GCM, fresh 96-bit IV per operation, with AAD binding
each blob to its role (`finch/vault-key/v1`, `finch/item/v1/<uuid>`). GCM's
authentication means tampering and blob-transplant attacks by a malicious
server fail closed (tested in `crypto.test.ts`).

## SRP-6a authentication

Login must not become the weak link that leaks password material to the
server. Finch uses SRP-6a (RFC 5054, 2048-bit group, SHA-256):

- Signup registers `v = g^x mod N`; **x** comes from 2SKD, so the verifier is
  as breach-resistant as the vault itself — an attacker with `v` still can't
  test password guesses without the Secret Key.
- Login exchanges ephemerals (A, B), then proofs: client sends M1, server
  answers M2. Mutual authentication — the client refuses to proceed if the
  server can't prove it holds `v` (anti-phishing property).
- The session key K is derived on both sides, never transmitted.
- Illegal-value attacks (A ≡ 0 mod N, B ≡ 0 mod N, u = 0) are rejected on
  both sides (tested in `srp.test.ts`).
- One shared TypeScript implementation runs in both browser and Node,
  eliminating cross-implementation padding/hashing mismatches.

Failure paths are deliberately indistinguishable: wrong password, wrong Secret
Key, and unknown account all produce the same generic 401. `/srp/start`
answers unknown emails with HMAC-derived fake salts to resist user
enumeration.

## What a full server breach yields (the honest inventory)

Everything in `src/lib/server/db.ts`:

- emails, salts — public-ish parameters
- SRP verifiers — guess-*checking* material, useless without Secret Keys
- wrapped vault keys + item blobs — AES-256-GCM ciphertext under 2SKD keys
- SHA-256 hashes of session tokens — unusable

No decryptable secret exists server-side. The live demo of this: open
DevTools → Network → `GET /api/vault` and read the response.

## Watchtower & generator

- **Breach check** uses HIBP's k-anonymity range API: only the first 5 hex
  chars of a local SHA-1 leave the device (with `Add-Padding` against traffic
  analysis). HIBP cannot learn which password was checked, or even which
  suffix matched.
- **Generator** uses `crypto.getRandomValues` with rejection sampling (no
  modulo bias) and reports honest entropy: log2 of the actual search space.
- **Strength** is zxcvbn (pattern-aware estimation), not naive charset rules.

## Known gaps vs. real 1Password (deliberate simplifications)

Interview honesty — what Finch does *not* do:

1. **No request-level MAC.** 1Password MACs API calls with the SRP session
   key K; Finch uses bearer tokens over (assumed) TLS.
2. **Memory hygiene is best-effort.** JavaScript can't zeroize strings;
   decrypted items live in GC-managed memory while unlocked. Native clients
   (and 1Password's Rust core) can do better.
3. **No account recovery.** 1Password offers org-level recovery via recovery
   groups (another layer of wrapped keys); Finch's answer is "keep your
   Emergency Kit."
4. **No sharing / multiple vaults yet.** The key hierarchy supports it; the
   feature doesn't exist.
5. **Web-client trust problem.** A served web app can be backdoored by the
   server at any time (serve malicious JS, exfiltrate on unlock). 1Password
   mitigates with signed native/extension clients. Fundamental to all
   web-delivered crypto.
6. **`localhost` HTTP in dev** — deploy behind TLS; SRP protects the password
   but not the session token or the served JS.
7. **Ephemeral SRP `b` is persisted** in `pending_logins` (2-minute TTL,
   single-use) instead of held in memory — a multi-process dev-server
   concession.
8. **PBKDF2 vs. Argon2**: PBKDF2-650k matches 1Password's current parameters
   (and WebCrypto support); Argon2id would be preferred if WebCrypto had it.

## Test coverage of the claims above

38 tests: 2SKD determinism/independence, wrap/unwrap failure with either
wrong secret, GCM tamper + AAD transplant rejection, full SRP round-trip,
wrong-password/wrong-Secret-Key/imposter-server/illegal-ephemeral rejection,
fresh session keys per login, end-to-end signup→login→push→new-device-pull→
decrypt against the real route handlers, and a plaintext-absence check on
synced payloads.
