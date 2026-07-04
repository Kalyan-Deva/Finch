// The client-side brain: account lifecycle, unlock/lock, item CRUD, sync.
//
// Invariants this module maintains:
//   1. The master password is a function argument only — never persisted,
//      never in module state, gone when the call returns.
//   2. The vault key exists only as a non-extractable CryptoKey held in
//      memory while unlocked; lock() drops the reference.
//   3. Everything that crosses to Dexie or fetch() is ciphertext.

import {
  fromBase64url,
  randomBytes,
  toBase64url,
} from "../crypto/encoding";
import { deriveAuk, deriveSrpX } from "../crypto/kdf";
import { generateSecretKey } from "../crypto/secret-key";
import {
  decryptItem,
  encryptItem,
  generateVaultKey,
  unwrapVaultKey,
  wrapVaultKey,
  type EncryptedBlob,
} from "../crypto/vault";
import {
  clientEphemeral,
  clientSession,
  computeVerifier,
  verifyServerProof,
} from "../srp/srp";
import type { ItemPayload, VaultItem } from "../items";
import {
  apiPullVault,
  apiPushItems,
  apiSignup,
  apiSrpStart,
  apiSrpVerify,
} from "./api";
import { localDb, type LocalItem } from "./db";

export interface UnlockedVault {
  vaultKey: CryptoKey;
  items: VaultItem[];
}

/** Create the account: generate secrets, register with the server, persist locally. */
export async function signup(
  email: string,
  password: string,
): Promise<{ secretKey: string }> {
  const secretKey = generateSecretKey();
  const accountSalt = randomBytes(16);
  const kdf = { email, password, secretKey, accountSalt };

  const [auk, srpX, vaultKeyRaw] = await Promise.all([
    deriveAuk(kdf),
    deriveSrpX(kdf),
    generateVaultKey(),
  ]);
  const keyset = await wrapVaultKey(auk, vaultKeyRaw);

  await apiSignup({
    email,
    accountSalt: toBase64url(accountSalt),
    srpSalt: toBase64url(randomBytes(16)),
    srpVerifier: computeVerifier(srpX).toString(16),
    keyset,
  });

  await localDb.account.put({
    id: "account",
    email,
    secretKey,
    accountSalt: toBase64url(accountSalt),
    keyset,
  });
  return { secretKey };
}

/** SRP login; returns a session token plus the account salt the server holds. */
export async function login(
  email: string,
  password: string,
  secretKey: string,
): Promise<{ sessionToken: string; accountSalt: string }> {
  const eph = clientEphemeral();
  const start = await apiSrpStart({ email, A: eph.A.toString(16) });

  const srpX = await deriveSrpX({
    email,
    password,
    secretKey,
    accountSalt: fromBase64url(start.accountSalt),
  });
  const session = await clientSession(
    email,
    srpX,
    eph,
    fromBase64url(start.srpSalt),
    BigInt("0x" + start.B),
  );
  const verify = await apiSrpVerify({
    loginId: start.loginId,
    M1: toBase64url(session.M1),
  });
  // Mutual auth: refuse to proceed if the server can't prove it knows v.
  if (!verifyServerProof(session, fromBase64url(verify.M2))) {
    throw new Error("Server failed to prove its identity (M2 mismatch)");
  }
  return { sessionToken: verify.sessionToken, accountSalt: start.accountSalt };
}

/**
 * First login on a new device: SRP-authenticate, pull the vault, verify the
 * credentials can actually unwrap the keyset, then persist locally.
 */
export async function signInNewDevice(
  email: string,
  password: string,
  secretKey: string,
): Promise<void> {
  const { sessionToken, accountSalt } = await login(email, password, secretKey);
  const vault = await apiPullVault(sessionToken);

  // Prove decryptability before saving anything.
  const auk = await deriveAuk({
    email,
    password,
    secretKey,
    accountSalt: fromBase64url(accountSalt),
  });
  await unwrapVaultKey(auk, vault.keyset); // throws on wrong credentials

  await localDb.transaction("rw", localDb.account, localDb.items, async () => {
    await localDb.account.put({
      id: "account",
      email,
      secretKey,
      accountSalt,
      keyset: vault.keyset,
      sessionToken,
    });
    await localDb.items.clear();
    for (const item of vault.items) {
      await localDb.items.put({
        id: item.id,
        blob: item.blob,
        version: item.version,
        deleted: item.deleted,
        updatedAt: item.updatedAt,
        dirty: false,
      });
    }
  });
}

/** Unlock the local vault: derive AUK, unwrap vault key, decrypt all items. */
export async function unlock(password: string): Promise<UnlockedVault> {
  const account = await localDb.account.get("account");
  if (!account) throw new Error("No local account");

  const auk = await deriveAuk({
    email: account.email,
    password,
    secretKey: account.secretKey,
    accountSalt: fromBase64url(account.accountSalt),
  });
  const vaultKey = await unwrapVaultKey(auk, account.keyset); // wrong password ⇒ throws

  const rows = await localDb.items.toArray();
  const items: VaultItem[] = [];
  for (const row of rows) {
    if (row.deleted) continue;
    const payload = await decryptItem<ItemPayload>(vaultKey, row.id, row.blob);
    items.push({ ...payload, id: row.id, version: row.version, updatedAt: row.updatedAt });
  }
  items.sort((a, b) => a.title.localeCompare(b.title));
  return { vaultKey, items };
}

export async function saveItem(
  vaultKey: CryptoKey,
  payload: ItemPayload,
  existingId?: string,
): Promise<VaultItem> {
  const id = existingId ?? crypto.randomUUID();
  const blob = await encryptItem(vaultKey, id, payload);
  const prev = existingId ? await localDb.items.get(existingId) : undefined;
  const row: LocalItem = {
    id,
    blob,
    version: prev?.version ?? 0,
    deleted: false,
    updatedAt: new Date().toISOString(),
    dirty: true,
  };
  await localDb.items.put(row);
  return { ...payload, id, version: row.version, updatedAt: row.updatedAt };
}

export async function deleteItem(vaultKey: CryptoKey, id: string): Promise<void> {
  const row = await localDb.items.get(id);
  if (!row) return;
  // Tombstone with a fresh (empty) blob so the plaintext isn't retained.
  const blob = await encryptItem(vaultKey, id, { type: "note", title: "", deleted: true });
  await localDb.items.put({ ...row, blob, deleted: true, dirty: true, updatedAt: new Date().toISOString() });
}

export interface SyncResult {
  pushed: number;
  pulled: number;
}

/**
 * Push dirty blobs, pull the authoritative vault, re-decrypt. Requires a live
 * session; on 401 callers should re-login (which needs the password, so we
 * surface it as "sync requires unlock").
 */
export async function sync(vaultKey: CryptoKey, sessionToken: string): Promise<SyncResult & { items: VaultItem[] }> {
  const dirty = await localDb.items.filter((i) => i.dirty).toArray();
  if (dirty.length > 0) {
    const res = await apiPushItems(sessionToken, {
      items: dirty.map((d) => ({ id: d.id, blob: d.blob, version: d.version, deleted: d.deleted })),
    });
    for (const acked of res.items) {
      await localDb.items.update(acked.id, {
        version: acked.version,
        updatedAt: acked.updatedAt,
        dirty: false,
      });
    }
  }

  const vault = await apiPullVault(sessionToken);
  let pulled = 0;
  for (const remote of vault.items) {
    const local = await localDb.items.get(remote.id);
    if (!local || (remote.version > local.version && !local.dirty)) {
      await localDb.items.put({
        id: remote.id,
        blob: remote.blob,
        version: remote.version,
        deleted: remote.deleted,
        updatedAt: remote.updatedAt,
        dirty: false,
      });
      pulled++;
    }
  }

  const rows = await localDb.items.toArray();
  const items: VaultItem[] = [];
  for (const row of rows) {
    if (row.deleted) continue;
    const payload = await decryptItem<ItemPayload>(vaultKey, row.id, row.blob);
    items.push({ ...payload, id: row.id, version: row.version, updatedAt: row.updatedAt });
  }
  items.sort((a, b) => a.title.localeCompare(b.title));
  return { pushed: dirty.length, pulled, items };
}

export async function getLocalAccount() {
  return localDb.account.get("account");
}

export async function setSessionToken(token: string | undefined) {
  await localDb.account.update("account", { sessionToken: token });
}

/** Wipe everything local (used to reset the demo / "erase device"). */
export async function eraseDevice(): Promise<void> {
  await localDb.transaction("rw", localDb.account, localDb.items, async () => {
    await localDb.account.clear();
    await localDb.items.clear();
  });
}
