"use client";

// The unlocked vault: item list, detail pane, editor, sync, and entry points
// to the Generator and Watchtower panels.

import { useMemo, useState } from "react";
import type { ItemPayload, VaultItem } from "@/lib/items";
import { deleteItem, saveItem, sync } from "@/lib/client/vault-controller";
import { passwordScore } from "@/lib/audit";
import { Button, Field, FinchLogo, StrengthMeter, inputCls } from "./FinchApp";
import { GeneratorPanel } from "./Generator";
import { WatchtowerPanel } from "./Watchtower";

export function VaultView({
  email,
  vaultKey,
  items,
  sessionToken,
  offline,
  onItemsChange,
  onLock,
}: {
  email: string;
  vaultKey: CryptoKey;
  items: VaultItem[];
  sessionToken?: string;
  offline: boolean;
  onItemsChange: (items: VaultItem[]) => void;
  onLock: () => void;
}) {
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState<VaultItem | "new" | null>(null);
  const [panel, setPanel] = useState<"generator" | "watchtower" | null>(null);
  const [syncState, setSyncState] = useState<string>(offline ? "offline" : "synced");

  const filtered = useMemo(() => {
    const q = query.toLowerCase();
    return items.filter(
      (i) =>
        i.title.toLowerCase().includes(q) ||
        i.username?.toLowerCase().includes(q) ||
        i.url?.toLowerCase().includes(q),
    );
  }, [items, query]);

  const selected = items.find((i) => i.id === selectedId) ?? null;

  async function doSync() {
    if (!sessionToken) {
      setSyncState("offline — lock & unlock to reconnect");
      return;
    }
    setSyncState("syncing…");
    try {
      const result = await sync(vaultKey, sessionToken);
      onItemsChange(result.items);
      setSyncState(`synced (↑${result.pushed} ↓${result.pulled})`);
    } catch {
      setSyncState("sync failed");
    }
  }

  async function handleSave(payload: ItemPayload, existingId?: string) {
    const saved = await saveItem(vaultKey, payload, existingId);
    const next = existingId
      ? items.map((i) => (i.id === existingId ? saved : i))
      : [...items, saved].sort((a, b) => a.title.localeCompare(b.title));
    onItemsChange(next);
    setEditing(null);
    setSelectedId(saved.id);
    void doSync();
  }

  async function handleDelete(id: string) {
    await deleteItem(vaultKey, id);
    onItemsChange(items.filter((i) => i.id !== id));
    setSelectedId(null);
    void doSync();
  }

  return (
    <div className="flex h-screen flex-col">
      <header className="flex flex-wrap items-center gap-2 border-b border-edge bg-surface px-3 py-2.5 backdrop-blur-2xl sm:gap-4 sm:px-4 sm:py-3">
        <div className="flex items-center gap-2 select-none">
          <FinchLogo className="h-7 w-7" />
          <span className="hidden font-semibold sm:inline">Finch</span>
        </div>
        <input
          className={`${inputCls} min-w-0 flex-1 sm:max-w-xs`}
          placeholder="Search vault…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="flex items-center gap-1.5 sm:ml-auto sm:gap-2">
          <span className="hidden text-xs text-muted md:inline" title="Sync status">
            {syncState}
          </span>
          <Button variant="ghost" className="!px-2.5 sm:!px-4" onClick={doSync}>Sync</Button>
          <Button variant="ghost" className="!px-2.5 sm:!px-4" onClick={() => setPanel("generator")}>
            <span className="sm:hidden">Gen</span>
            <span className="hidden sm:inline">Generator</span>
          </Button>
          <Button variant="ghost" className="!px-2.5 sm:!px-4" onClick={() => setPanel("watchtower")}>
            <span className="sm:hidden">Watch</span>
            <span className="hidden sm:inline">Watchtower</span>
          </Button>
          <Button variant="ghost" className="!px-2.5 sm:!px-4" onClick={onLock} title={email}>Lock</Button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        {/* Phone: list and detail are alternating full-width screens; ≥md they sit side by side. */}
        <aside
          className={`${selected ? "hidden md:flex" : "flex"} w-full shrink-0 flex-col border-edge bg-surface backdrop-blur-2xl md:w-72 md:border-r`}
        >
          <div className="flex items-center justify-between px-4 py-3">
            <span className="text-xs font-medium uppercase tracking-wider text-muted">
              {items.length} item{items.length === 1 ? "" : "s"}
            </span>
            <Button onClick={() => setEditing("new")} className="!px-3 !py-1">
              + New
            </Button>
          </div>
          <ul className="min-h-0 flex-1 overflow-y-auto">
            {filtered.map((item) => (
              <li key={item.id}>
                <button
                  onClick={() => setSelectedId(item.id)}
                  className={`w-full cursor-pointer border-l-2 px-4 py-2.5 text-left transition ${
                    selectedId === item.id
                      ? "border-accent bg-accent-soft"
                      : "border-transparent hover:bg-surface-2"
                  }`}
                >
                  <div className="truncate text-sm font-medium">{item.title || "Untitled"}</div>
                  <div className="truncate text-xs text-muted">
                    {item.type === "login" ? item.username || item.url || "login" : "secure note"}
                  </div>
                </button>
              </li>
            ))}
            {filtered.length === 0 ? (
              <li className="px-4 py-8 text-center text-sm text-muted">
                {items.length === 0 ? "Vault is empty. Add your first item." : "No matches."}
              </li>
            ) : null}
          </ul>
        </aside>

        <section
          className={`${selected ? "block" : "hidden md:block"} min-w-0 flex-1 overflow-y-auto p-4 sm:p-6`}
        >
          {selected ? (
            <ItemDetail
              item={selected}
              onBack={() => setSelectedId(null)}
              onEdit={() => setEditing(selected)}
              onDelete={() => handleDelete(selected.id)}
            />
          ) : (
            <div className="flex h-full items-center justify-center text-sm text-muted">
              Select an item, or create one.
            </div>
          )}
        </section>
      </div>

      {editing ? (
        <ItemEditor
          item={editing === "new" ? null : editing}
          onCancel={() => setEditing(null)}
          onSave={handleSave}
        />
      ) : null}
      {panel === "generator" ? <GeneratorPanel onClose={() => setPanel(null)} /> : null}
      {panel === "watchtower" ? (
        <WatchtowerPanel
          items={items}
          onClose={() => setPanel(null)}
          onOpenItem={(id) => {
            setSelectedId(id);
            setPanel(null);
          }}
        />
      ) : null}
    </div>
  );
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className="cursor-pointer rounded border border-edge px-2 py-0.5 text-[11px] text-muted transition hover:text-foreground"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
        // Best-effort clipboard hygiene: overwrite after 30s.
        setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30_000);
      }}
    >
      {copied ? "copied ✓" : `copy ${label}`}
    </button>
  );
}

function ItemDetail({
  item,
  onBack,
  onEdit,
  onDelete,
}: {
  item: VaultItem;
  onBack: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [reveal, setReveal] = useState(false);

  return (
    <div className="mx-auto max-w-2xl">
      <button
        onClick={onBack}
        className="mb-3 flex cursor-pointer items-center gap-1 text-sm text-muted transition hover:text-foreground md:hidden"
      >
        ← All items
      </button>
      <div className="mb-6 flex items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold">{item.title || "Untitled"}</h2>
          <p className="text-xs text-muted">
            {item.type === "login" ? "Login" : "Secure note"} · updated{" "}
            {new Date(item.updatedAt).toLocaleString()}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="ghost" onClick={onEdit}>Edit</Button>
          <Button variant="danger" onClick={onDelete}>Delete</Button>
        </div>
      </div>

      <dl className="glass flex flex-col gap-4 rounded-xl p-5">
        {item.username ? (
          <Row label="username">
            <span className="font-mono text-sm">{item.username}</span>
            <CopyButton value={item.username} label="username" />
          </Row>
        ) : null}
        {item.password ? (
          <Row label="password">
            <span className="font-mono text-sm tracking-wide">
              {reveal ? item.password : "•".repeat(Math.min(item.password.length, 18))}
            </span>
            <button
              className="cursor-pointer rounded border border-edge px-2 py-0.5 text-[11px] text-muted transition hover:text-foreground"
              onClick={() => setReveal(!reveal)}
            >
              {reveal ? "hide" : "reveal"}
            </button>
            <CopyButton value={item.password} label="password" />
          </Row>
        ) : null}
        {item.url ? (
          <Row label="website">
            <a
              className="text-sm text-accent hover:underline"
              href={item.url.startsWith("http") ? item.url : `https://${item.url}`}
              target="_blank"
              rel="noreferrer"
            >
              {item.url}
            </a>
          </Row>
        ) : null}
        {item.notes ? (
          <Row label="notes">
            <p className="whitespace-pre-wrap text-sm">{item.notes}</p>
          </Row>
        ) : null}
      </dl>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[90px_1fr] items-baseline gap-3">
      <dt className="text-xs uppercase tracking-wider text-muted">{label}</dt>
      <dd className="flex flex-wrap items-center gap-2">{children}</dd>
    </div>
  );
}

function ItemEditor({
  item,
  onCancel,
  onSave,
}: {
  item: VaultItem | null;
  onCancel: () => void;
  onSave: (payload: ItemPayload, existingId?: string) => Promise<void>;
}) {
  const [type, setType] = useState<ItemPayload["type"]>(item?.type ?? "login");
  const [title, setTitle] = useState(item?.title ?? "");
  const [username, setUsername] = useState(item?.username ?? "");
  const [password, setPassword] = useState(item?.password ?? "");
  const [url, setUrl] = useState(item?.url ?? "");
  const [notes, setNotes] = useState(item?.notes ?? "");
  const [showGenerator, setShowGenerator] = useState(false);
  const [busy, setBusy] = useState(false);

  const strength = password ? passwordScore(password) : null;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !title) return;
    setBusy(true);
    await onSave(
      {
        type,
        title,
        ...(type === "login" ? { username, password, url } : {}),
        notes,
      },
      item?.id,
    );
  }

  return (
    <Modal title={item ? "Edit item" : "New item"} onClose={onCancel}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {!item ? (
          <div className="flex gap-2">
            {(["login", "note"] as const).map((t) => (
              <button
                type="button"
                key={t}
                onClick={() => setType(t)}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-sm transition ${
                  type === t
                    ? "border-accent bg-accent-soft text-accent"
                    : "border-edge text-muted hover:text-foreground"
                }`}
              >
                {t === "login" ? "Login" : "Secure note"}
              </button>
            ))}
          </div>
        ) : null}

        <Field label="Title">
          <input className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} autoFocus />
        </Field>

        {type === "login" ? (
          <>
            <Field label="Username / email">
              <input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label="Password">
              <div className="flex gap-2">
                <input
                  className={`${inputCls} font-mono`}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Button type="button" variant="ghost" onClick={() => setShowGenerator(true)}>
                  Generate
                </Button>
              </div>
              {strength ? <StrengthMeter score={strength.score} label={strength.label} /> : null}
            </Field>
            <Field label="Website">
              <input className={inputCls} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="github.com" />
            </Field>
          </>
        ) : null}

        <Field label="Notes">
          <textarea
            className={`${inputCls} min-h-20 resize-y`}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </Field>

        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || !title}>
            {busy ? "Encrypting…" : "Save"}
          </Button>
        </div>
      </form>

      {showGenerator ? (
        <GeneratorPanel
          onClose={() => setShowGenerator(false)}
          onUse={(value) => {
            setPassword(value);
            setShowGenerator(false);
          }}
        />
      ) : null}
    </Modal>
  );
}

export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/60 p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="glass max-h-[85vh] w-full max-w-lg overflow-y-auto rounded-2xl p-6">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-lg font-medium">{title}</h3>
          <button
            onClick={onClose}
            className="cursor-pointer rounded px-2 text-muted transition hover:text-foreground"
            aria-label="Close"
          >
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
