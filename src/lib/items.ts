// Item payload shapes. These exist ONLY in plaintext inside an unlocked
// client's memory; at rest and on the wire they are always AES-GCM blobs.

export type ItemType = "login" | "note";

export interface ItemPayload {
  type: ItemType;
  title: string;
  username?: string;
  password?: string;
  url?: string;
  notes?: string;
}

/** A decrypted item as held in React state while the vault is unlocked. */
export interface VaultItem extends ItemPayload {
  id: string;
  version: number;
  updatedAt: string;
}
