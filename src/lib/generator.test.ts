import { describe, expect, it } from "vitest";
import { generatePassphrase, generatePassword } from "./generator";
import { findReused, findWeak, passwordScore } from "./audit";
import type { VaultItem } from "./items";

describe("generator", () => {
  it("respects length and includes each selected class", () => {
    for (let i = 0; i < 20; i++) {
      const { value } = generatePassword({ length: 16, upper: true, digits: true, symbols: true });
      expect(value).toHaveLength(16);
      expect(value).toMatch(/[a-z]/);
      expect(value).toMatch(/[A-Z]/);
      expect(value).toMatch(/[0-9]/);
      expect(value).toMatch(/[!@#$%^&*()\-_=+[\]{};:,.<>?]/);
    }
  });

  it("computes honest entropy", () => {
    const full = generatePassword({ length: 20, upper: true, digits: true, symbols: true });
    expect(full.entropyBits).toBe(Math.round(20 * Math.log2(26 + 26 + 10 + 25)));
    const phrase = generatePassphrase(6);
    expect(phrase.entropyBits).toBe(48);
    expect(phrase.value.split("-")).toHaveLength(6);
  });

  it("produces unique outputs", () => {
    const outputs = new Set(
      Array.from({ length: 50 }, () =>
        generatePassword({ length: 16, upper: true, digits: true, symbols: false }).value,
      ),
    );
    expect(outputs.size).toBe(50);
  });
});

describe("audit", () => {
  const item = (id: string, title: string, password?: string): VaultItem => ({
    id,
    title,
    type: "login",
    password,
    version: 1,
    updatedAt: "2026-07-04T00:00:00Z",
  });

  it("finds reused passwords", () => {
    const findings = findReused([
      item("1", "GitHub", "same-password"),
      item("2", "GitLab", "same-password"),
      item("3", "Unique", "different-one"),
      item("4", "No password"),
    ]);
    expect(findings.map((f) => f.itemId).sort()).toEqual(["1", "2"]);
  });

  it("flags weak passwords, passes strong ones", () => {
    const findings = findWeak([
      item("1", "Bad", "password123"),
      item("2", "Good", "kR9$mVx2#pLq8@Wz4n"),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0].itemId).toBe("1");
  });

  it("scores strength for the meter", () => {
    expect(passwordScore("password").score).toBeLessThanOrEqual(1);
    expect(passwordScore("kR9$mVx2#pLq8@Wz4n").score).toBe(4);
  });
});
