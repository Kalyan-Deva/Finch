"use client";

// Watchtower panel: local checks run instantly; the breach check calls the
// HIBP range API (k-anonymity — only 5 hex chars of a SHA-1 ever leave the
// device) and is opt-in per click since it's a network call.

import { useMemo, useState } from "react";
import {
  findBreached,
  findReused,
  findWeak,
  type AuditFinding,
} from "@/lib/audit";
import type { VaultItem } from "@/lib/items";
import { Button } from "./FinchApp";
import { Modal } from "./Vault";

export function WatchtowerPanel({
  items,
  onClose,
  onOpenItem,
}: {
  items: VaultItem[];
  onClose: () => void;
  onOpenItem: (id: string) => void;
}) {
  const local = useMemo(
    () => [...findReused(items), ...findWeak(items)],
    [items],
  );
  const [breached, setBreached] = useState<AuditFinding[] | null>(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runBreachCheck() {
    setChecking(true);
    setError(null);
    try {
      setBreached(await findBreached(items));
    } catch {
      setError("Breach check failed — are you online?");
    } finally {
      setChecking(false);
    }
  }

  const findings = [...(breached ?? []), ...local];
  const passwordCount = items.filter((i) => i.password).length;

  return (
    <Modal title="Watchtower" onClose={onClose}>
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between rounded-xl border border-edge bg-surface-2 p-4">
          <div className="text-sm">
            <div className="font-medium">
              {passwordCount} password{passwordCount === 1 ? "" : "s"} ·{" "}
              {findings.length === 0 ? (
                <span className="text-success">no issues found</span>
              ) : (
                <span className="text-danger">
                  {findings.length} finding{findings.length === 1 ? "" : "s"}
                </span>
              )}
            </div>
            <div className="mt-1 text-xs text-muted">
              Breach check sends only a 5-char hash prefix to haveibeenpwned.com
              (k-anonymity) — never a password or full hash.
            </div>
          </div>
          <Button variant="ghost" onClick={runBreachCheck} disabled={checking || passwordCount === 0}>
            {checking ? "Checking…" : breached ? "Re-check breaches" : "Check breaches"}
          </Button>
        </div>

        {error ? <p className="text-xs text-danger">{error}</p> : null}

        <ul className="flex flex-col gap-2">
          {findings.map((f, i) => (
            <li key={`${f.kind}-${f.itemId}-${i}`}>
              <button
                onClick={() => onOpenItem(f.itemId)}
                className="w-full cursor-pointer rounded-lg border border-edge bg-surface px-4 py-3 text-left transition hover:border-accent/50"
              >
                <div className="flex items-center gap-2">
                  <Badge kind={f.kind} />
                  <span className="text-sm font-medium">{f.title || "Untitled"}</span>
                </div>
                <div className="mt-0.5 text-xs text-muted">{f.detail}</div>
              </button>
            </li>
          ))}
          {findings.length === 0 ? (
            <li className="py-6 text-center text-sm text-muted">
              {passwordCount === 0
                ? "Add some logins first."
                : "Nothing reused or weak. Run the breach check for full coverage."}
            </li>
          ) : null}
        </ul>
      </div>
    </Modal>
  );
}

function Badge({ kind }: { kind: AuditFinding["kind"] }) {
  const styles = {
    breached: "bg-danger/15 text-danger border-danger/40",
    reused: "bg-accent-soft text-accent border-accent/40",
    weak: "bg-surface-2 text-muted border-edge",
  }[kind];
  return (
    <span className={`rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider ${styles}`}>
      {kind}
    </span>
  );
}
