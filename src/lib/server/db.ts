// SQLite storage. Everything the server holds is listed here — this file IS
// the answer to "what does an attacker get from a full server breach?":
//
//   - email, salts            → public-ish parameters, not secrets
//   - srp_verifier            → allows *checking* password+SecretKey guesses,
//                               not making them; useless without the Secret
//                               Key, which never touches the server
//   - keyset (wrapped key)    → AES-GCM ciphertext under the AUK
//   - item blobs              → AES-GCM ciphertext under the vault key
//   - session token hashes    → tokens themselves are unrecoverable
//
// No plaintext, no password hashes, no keys.

import Database from "better-sqlite3";
import path from "node:path";
import fs from "node:fs";

let db: Database.Database | null = null;

export function getDb(): Database.Database {
  if (db) return db;
  const dbPath = process.env.FINCH_DB ?? path.join(process.cwd(), "data", "finch.db");
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY,
      email         TEXT NOT NULL UNIQUE,
      account_salt  TEXT NOT NULL,
      srp_salt      TEXT NOT NULL,
      srp_verifier  TEXT NOT NULL,
      keyset        TEXT NOT NULL,
      created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    );

    CREATE TABLE IF NOT EXISTS pending_logins (
      id         TEXT PRIMARY KEY,
      email      TEXT NOT NULL,
      a_pub      TEXT NOT NULL,
      b_secret   TEXT NOT NULL,
      b_pub      TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id    INTEGER NOT NULL REFERENCES users(id),
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS items (
      user_id    INTEGER NOT NULL REFERENCES users(id),
      id         TEXT NOT NULL,
      blob       TEXT NOT NULL,
      version    INTEGER NOT NULL,
      deleted    INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (user_id, id)
    );
  `);
  return db;
}

/** Test hook: close and drop the cached handle so a fresh FINCH_DB applies. */
export function resetDbForTests(): void {
  db?.close();
  db = null;
}
