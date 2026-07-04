// Watchtower-lite: reused / weak / breached password detection.
//
// The breach check uses HIBP's k-anonymity range API: we SHA-1 the password
// locally, send ONLY the first 5 hex chars, and receive every suffix in that
// bucket (~800 of them). The full hash — let alone the password — never
// leaves the client, and HIBP learns nothing about which suffix we wanted.
// This is the same approach 1Password Watchtower uses.

import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as zxcvbnCommon from "@zxcvbn-ts/language-common";
import * as zxcvbnEn from "@zxcvbn-ts/language-en";
import { toHex, utf8 } from "./crypto/encoding";
import type { VaultItem } from "./items";

const strengthChecker = new ZxcvbnFactory({
  dictionary: { ...zxcvbnCommon.dictionary, ...zxcvbnEn.dictionary },
  graphs: zxcvbnCommon.adjacencyGraphs,
  translations: zxcvbnEn.translations,
});

function zxcvbn(password: string) {
  return strengthChecker.check(password);
}

export interface AuditFinding {
  itemId: string;
  title: string;
  kind: "reused" | "weak" | "breached";
  detail: string;
}

export function findReused(items: VaultItem[]): AuditFinding[] {
  const byPassword = new Map<string, VaultItem[]>();
  for (const item of items) {
    if (!item.password) continue;
    const group = byPassword.get(item.password) ?? [];
    group.push(item);
    byPassword.set(item.password, group);
  }
  const findings: AuditFinding[] = [];
  for (const group of byPassword.values()) {
    if (group.length < 2) continue;
    for (const item of group) {
      findings.push({
        itemId: item.id,
        title: item.title,
        kind: "reused",
        detail: `Same password as ${group.length - 1} other item${group.length > 2 ? "s" : ""}`,
      });
    }
  }
  return findings;
}

export function findWeak(items: VaultItem[]): AuditFinding[] {
  const findings: AuditFinding[] = [];
  for (const item of items) {
    if (!item.password) continue;
    const result = zxcvbn(item.password);
    if (result.score <= 2) {
      findings.push({
        itemId: item.id,
        title: item.title,
        kind: "weak",
        detail:
          result.feedback.warning ||
          `Offline crack estimate: ${result.crackTimes.offlineSlowHashingXPerSecond.display}`,
      });
    }
  }
  return findings;
}

/** zxcvbn score 0-4 for the strength meter in the item editor. */
export function passwordScore(password: string): { score: 0 | 1 | 2 | 3 | 4; label: string } {
  const { score } = zxcvbn(password);
  const labels = ["very weak", "weak", "fair", "strong", "very strong"] as const;
  return { score, label: labels[score] };
}

async function sha1Hex(s: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-1", utf8(s) as BufferSource);
  return toHex(new Uint8Array(digest)).toUpperCase();
}

/** k-anonymity breach lookup. Returns the breach count (0 = not found). */
export async function hibpBreachCount(password: string): Promise<number> {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { "Add-Padding": "true" }, // HIBP pads responses against traffic analysis
  });
  if (!res.ok) throw new Error(`HIBP request failed (${res.status})`);
  const text = await res.text();
  for (const line of text.split("\n")) {
    const [candidate, count] = line.trim().split(":");
    if (candidate === suffix) return parseInt(count, 10) || 0;
  }
  return 0;
}

export async function findBreached(items: VaultItem[]): Promise<AuditFinding[]> {
  const findings: AuditFinding[] = [];
  // Dedupe identical passwords so we hit HIBP once per unique password.
  const unique = new Map<string, VaultItem[]>();
  for (const item of items) {
    if (!item.password) continue;
    const group = unique.get(item.password) ?? [];
    group.push(item);
    unique.set(item.password, group);
  }
  for (const [password, group] of unique) {
    const count = await hibpBreachCount(password);
    if (count > 0) {
      for (const item of group) {
        findings.push({
          itemId: item.id,
          title: item.title,
          kind: "breached",
          detail: `Seen ${count.toLocaleString()} times in known breaches`,
        });
      }
    }
  }
  return findings;
}
