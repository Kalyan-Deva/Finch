// GET /api/vault — pull the full vault: wrapped keyset + all item blobs.
// This is what a new device downloads after SRP login; without the user's
// password AND Secret Key it is undecryptable ciphertext.

import type { SyncItem, VaultResponse } from "@/lib/api-types";
import { authenticate } from "@/lib/server/auth";
import { getDb } from "@/lib/server/db";

export async function GET(request: Request) {
  const userId = await authenticate(request);
  if (userId === null) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  const db = getDb();
  const user = db.prepare("SELECT keyset FROM users WHERE id = ?").get(userId) as {
    keyset: string;
  };
  const rows = db
    .prepare("SELECT id, blob, version, deleted, updated_at FROM items WHERE user_id = ?")
    .all(userId) as Array<{
    id: string;
    blob: string;
    version: number;
    deleted: number;
    updated_at: string;
  }>;

  const items: SyncItem[] = rows.map((r) => ({
    id: r.id,
    blob: JSON.parse(r.blob),
    version: r.version,
    deleted: r.deleted === 1,
    updatedAt: r.updated_at,
  }));
  const res: VaultResponse = { keyset: JSON.parse(user.keyset), items };
  return Response.json(res);
}
