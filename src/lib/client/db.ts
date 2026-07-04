// Local persistence (IndexedDB via Dexie). Mirrors the server's trust model:
// nothing in here is decryptable without the master password.
//
// What IS stored locally:
//   - the Secret Key. This is by design, same as 1Password: the Secret Key is
//     the "something this device has" factor. It protects against a SERVER
//     breach; the master password (never stored anywhere) protects against a
//     DEVICE breach. Each secret covers the other's failure mode.
//   - account salts, the wrapped keyset, encrypted item blobs, sync state.

import Dexie, { type EntityTable } from "dexie";
import type { EncryptedBlob } from "../crypto/vault";

export interface LocalAccount {
  id: "account"; // singleton row
  email: string;
  secretKey: string;
  accountSalt: string; // base64url
  keyset: EncryptedBlob; // vault key wrapped under AUK
  sessionToken?: string;
}

export interface LocalItem {
  id: string;
  blob: EncryptedBlob;
  version: number; // last server-acknowledged version (0 = never synced)
  deleted: boolean;
  updatedAt: string;
  dirty: boolean; // has local changes not yet pushed
}

export class FinchLocalDb extends Dexie {
  account!: EntityTable<LocalAccount, "id">;
  items!: EntityTable<LocalItem, "id">;

  constructor() {
    super("finch");
    this.version(1).stores({
      account: "id",
      items: "id, dirty",
    });
  }
}

export const localDb = new FinchLocalDb();
