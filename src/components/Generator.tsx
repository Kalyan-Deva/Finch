"use client";

import { useMemo, useState } from "react";
import {
  generatePassphrase,
  generatePassword,
  type PasswordOptions,
} from "@/lib/generator";
import { Button } from "./FinchApp";
import { Modal } from "./Vault";

export function GeneratorPanel({
  onClose,
  onUse,
}: {
  onClose: () => void;
  onUse?: (value: string) => void;
}) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [opts, setOpts] = useState<PasswordOptions>({
    length: 20,
    upper: true,
    digits: true,
    symbols: true,
  });
  const [wordCount, setWordCount] = useState(6);
  const [nonce, setNonce] = useState(0); // bump to force a fresh generation
  const [copiedValue, setCopiedValue] = useState<string | null>(null);

  // Derived, not stored: regenerates whenever any setting (or the nonce) changes.
  const result = useMemo(() => {
    void nonce; // sole purpose: invalidate the memo on "Regenerate"
    return mode === "password" ? generatePassword(opts) : generatePassphrase(wordCount);
  }, [mode, opts, wordCount, nonce]);
  const copied = copiedValue === result.value;

  function regenerate() {
    setNonce((n) => n + 1);
  }

  const entropyNote =
    result.entropyBits >= 80
      ? "beyond any realistic offline attack"
      : result.entropyBits >= 60
        ? "strong against online + most offline attacks"
        : "fine behind rate limiting; weak against offline cracking";

  return (
    <Modal title="Password generator" onClose={onClose}>
      <div className="flex flex-col gap-4">
        <div className="flex gap-2">
          {(["password", "passphrase"] as const).map((m) => (
            <button
              key={m}
              onClick={() => setMode(m)}
              className={`cursor-pointer rounded-lg border px-3 py-1.5 text-sm transition ${
                mode === m
                  ? "border-accent bg-accent-soft text-accent"
                  : "border-edge text-muted hover:text-foreground"
              }`}
            >
              {m === "password" ? "Random password" : "Passphrase"}
            </button>
          ))}
        </div>

        <div className="rounded-xl border border-edge bg-surface-2 p-4">
          <div className="break-all font-mono text-base leading-relaxed">{result.value}</div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-muted">
            <span>
              ~{result.entropyBits} bits of entropy — {entropyNote}
            </span>
          </div>
        </div>

        {mode === "password" ? (
          <div className="flex flex-col gap-3 text-sm">
            <label className="flex items-center gap-3">
              <span className="w-16 text-muted">Length</span>
              <input
                type="range"
                min={8}
                max={64}
                value={opts.length}
                onChange={(e) => setOpts({ ...opts, length: +e.target.value })}
                className="flex-1 accent-[var(--accent)]"
              />
              <span className="w-8 text-right font-mono">{opts.length}</span>
            </label>
            {(
              [
                ["upper", "Uppercase (A–Z)"],
                ["digits", "Digits (0–9)"],
                ["symbols", "Symbols (!@#…)"],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={opts[key]}
                  onChange={(e) => setOpts({ ...opts, [key]: e.target.checked })}
                  className="accent-[var(--accent)]"
                />
                {label}
              </label>
            ))}
          </div>
        ) : (
          <label className="flex items-center gap-3 text-sm">
            <span className="w-16 text-muted">Words</span>
            <input
              type="range"
              min={4}
              max={12}
              value={wordCount}
              onChange={(e) => setWordCount(+e.target.value)}
              className="flex-1 accent-[var(--accent)]"
            />
            <span className="w-8 text-right font-mono">{wordCount}</span>
          </label>
        )}

        <div className="flex gap-2">
          <Button variant="ghost" onClick={() => regenerate()}>
            Regenerate
          </Button>
          <Button
            variant="ghost"
            onClick={async () => {
              await navigator.clipboard.writeText(result.value);
              setCopiedValue(result.value);
            }}
          >
            {copied ? "Copied ✓" : "Copy"}
          </Button>
          {onUse ? (
            <Button className="flex-1" onClick={() => onUse(result.value)}>
              Use this password
            </Button>
          ) : null}
        </div>
      </div>
    </Modal>
  );
}
