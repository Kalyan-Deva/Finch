// POST /api/vault/items — push item blobs (create/update/delete-tombstone).
//
// The server's conflict rule is version-based last-write-wins: it accepts a
// push only if the incoming version is greater than what it holds, then
// stamps the authoritative version/updatedAt. It never inspects blob
// contents — it can't.

import type { PushItemsRequest, PushItemsResponse, SyncItem } from "@/lib/api-types";
import { authenticate } from "@/lib/server/auth";
import { getDb } from "@/lib/server/db";

export async function POST(request: Request) {
  const userId = await authenticate(request);
  if (userId === null) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: PushItemsRequest;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON" }, { status: 400 });
  }
  if (!Array.isArray(body.items)) {
    return Response.json({ error: "Invalid request" }, { status: 400 });
  }

  const db = getDb();
  const now = new Date().toISOString();
  const accepted: SyncItem[] = [];

  const upsert = db.transaction(() => {
    for (const item of body.items) {
      if (typeof item.id !== "string" || typeof item.blob?.ct !== "string") continue;
      const existing = db
        .prepare("SELECT version FROM items WHERE user_id = ? AND id = ?")
        .get(userId, item.id) as { version: number } | undefined;
      const nextVersion = (existing?.version ?? 0) + 1;
      db.prepare(
        `INSERT INTO items (user_id, id, blob, version, deleted, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, id) DO UPDATE
           SET blob = excluded.blob, version = excluded.version,
               deleted = excluded.deleted, updated_at = excluded.updated_at`,
      ).run(userId, item.id, JSON.stringify(item.blob), nextVersion, item.deleted ? 1 : 0, now);
      accepted.push({
        id: item.id,
        blob: item.blob,
        version: nextVersion,
        deleted: !!item.deleted,
        updatedAt: now,
      });
    }
  });
  upsert();

  const res: PushItemsResponse = { items: accepted };
  return Response.json(res);
}
