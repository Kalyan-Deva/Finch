// Wire types shared by client and server. Everything here is either public
// parameters, opaque ciphertext, or SRP protocol values — nothing in this
// file ever carries a plaintext secret.

import type { EncryptedBlob } from "./crypto/vault";

export interface SignupRequest {
  email: string;
  accountSalt: string; // base64url, 16 bytes — feeds the PBKDF2 salt derivation
  srpSalt: string; // base64url, 16 bytes — feeds SRP proofs
  srpVerifier: string; // hex bigint, v = g^x. NOT x. Cannot be replayed as a login.
  keyset: EncryptedBlob; // the vault key wrapped under the AUK
}

export interface SrpStartRequest {
  email: string;
  A: string; // hex bigint, client public ephemeral
}

export interface SrpStartResponse {
  loginId: string;
  accountSalt: string; // base64url — needed to derive x on a new device
  srpSalt: string; // base64url
  B: string; // hex bigint, server public ephemeral
}

export interface SrpVerifyRequest {
  loginId: string;
  M1: string; // base64url, client proof
}

export interface SrpVerifyResponse {
  M2: string; // base64url, server proof — client MUST verify before trusting
  sessionToken: string;
}

export interface SyncItem {
  id: string; // UUIDv4, public
  blob: EncryptedBlob; // opaque to the server
  version: number;
  updatedAt: string; // ISO, server-assigned
  deleted: boolean; // tombstone so deletions sync
}

export interface VaultResponse {
  keyset: EncryptedBlob;
  items: SyncItem[];
}

export interface PushItemsRequest {
  items: Array<Pick<SyncItem, "id" | "blob" | "version" | "deleted">>;
}

export interface PushItemsResponse {
  items: SyncItem[]; // server-accepted state (authoritative versions)
}
