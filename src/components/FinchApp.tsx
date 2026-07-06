"use client";

// App shell + state machine. Secrets policy in React terms:
//   - the master password lives only in local <input> state inside the auth
//     views and is passed down a single call stack, never lifted or stored;
//   - the unlocked vault key + decrypted items live here in memory and are
//     dropped on lock() / auto-lock.

import { useCallback, useEffect, useRef, useState } from "react";
import type { VaultItem } from "@/lib/items";
import {
  eraseDevice,
  getLocalAccount,
  login,
  setSessionToken,
  signInNewDevice,
  signup,
  sync,
  unlock,
} from "@/lib/client/vault-controller";
import { passwordScore } from "@/lib/audit";
import { VaultView } from "./Vault";

const AUTO_LOCK_MS = 5 * 60 * 1000;

type Phase =
  | { name: "loading" }
  | { name: "welcome" }
  | { name: "signup" }
  | { name: "kit"; secretKey: string; email: string; password: string }
  | { name: "signin" }
  | { name: "locked"; email: string }
  | {
      name: "unlocked";
      email: string;
      vaultKey: CryptoKey;
      items: VaultItem[];
      sessionToken?: string;
      offline: boolean;
    };

export default function FinchApp() {
  const [phase, setPhase] = useState<Phase>({ name: "loading" });
  const [insecure, setInsecure] = useState(false);

  useEffect(() => {
    (async () => {
      // WebCrypto only exists in secure contexts (HTTPS or localhost). Opening
      // the dev server from another device via plain http://<ip>:port strips
      // crypto.subtle and nothing can work — say so instead of failing weirdly.
      if (!window.isSecureContext || !crypto?.subtle) {
        setInsecure(true);
        return;
      }
      const account = await getLocalAccount();
      setPhase(account ? { name: "locked", email: account.email } : { name: "welcome" });
    })();
  }, []);

  const lock = useCallback(() => {
    setPhase((p) =>
      p.name === "unlocked" ? { name: "locked", email: p.email } : p,
    );
  }, []);

  // Auto-lock on inactivity — decrypted secrets shouldn't outlive the user's
  // attention. Any pointer/key activity resets the timer.
  const lockTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (phase.name !== "unlocked") return;
    const reset = () => {
      if (lockTimer.current) clearTimeout(lockTimer.current);
      lockTimer.current = setTimeout(lock, AUTO_LOCK_MS);
    };
    reset();
    const events = ["mousemove", "keydown", "pointerdown"] as const;
    events.forEach((e) => window.addEventListener(e, reset));
    return () => {
      if (lockTimer.current) clearTimeout(lockTimer.current);
      events.forEach((e) => window.removeEventListener(e, reset));
    };
  }, [phase.name, lock]);

  /** Shared unlock path: decrypt locally, then best-effort SRP login + sync. */
  const doUnlock = useCallback(async (email: string, password: string) => {
    const { vaultKey, items } = await unlock(password);
    let sessionToken: string | undefined;
    let finalItems = items;
    let offline = false;
    try {
      const account = await getLocalAccount();
      const result = await login(email, password, account!.secretKey);
      sessionToken = result.sessionToken;
      await setSessionToken(sessionToken);
      const synced = await sync(vaultKey, sessionToken);
      finalItems = synced.items;
    } catch {
      offline = true; // local-first: the vault works without the server
    }
    setPhase({ name: "unlocked", email, vaultKey, items: finalItems, sessionToken, offline });
  }, []);

  if (insecure) {
    return (
      <Shell>
        <div className="glass w-full max-w-md rounded-2xl p-6">
          <h2 className="mb-2 text-lg font-medium">Secure context required</h2>
          <p className="text-sm text-muted">
            Browsers only expose WebCrypto on <span className="font-mono">https://</span> pages
            or <span className="font-mono">localhost</span> — and Finch does all of its
            encryption with WebCrypto, so it can&apos;t run from{" "}
            <span className="font-mono">{typeof window !== "undefined" ? window.location.origin : ""}</span>.
          </p>
          <ul className="mt-3 list-disc pl-5 text-sm text-muted">
            <li>On this machine: use <span className="font-mono">http://localhost:3010</span></li>
            <li>
              From a phone: run <span className="font-mono">npx next dev --experimental-https</span>{" "}
              and open <span className="font-mono">https://&lt;pc-ip&gt;:3010</span>, or tunnel
              (e.g. <span className="font-mono">cloudflared</span>, <span className="font-mono">ngrok</span>)
            </li>
          </ul>
        </div>
      </Shell>
    );
  }

  switch (phase.name) {
    case "loading":
      return <Shell />;
    case "welcome":
      return (
        <Shell>
          <WelcomeView
            onCreate={() => setPhase({ name: "signup" })}
            onSignIn={() => setPhase({ name: "signin" })}
          />
        </Shell>
      );
    case "signup":
      return (
        <Shell>
          <SignupView
            onBack={() => setPhase({ name: "welcome" })}
            onDone={(email, password, secretKey) =>
              setPhase({ name: "kit", email, password, secretKey })
            }
          />
        </Shell>
      );
    case "kit":
      return (
        <Shell>
          <EmergencyKitView
            email={phase.email}
            secretKey={phase.secretKey}
            onConfirm={() => doUnlock(phase.email, phase.password)}
          />
        </Shell>
      );
    case "signin":
      return (
        <Shell>
          <SignInView
            onBack={() => setPhase({ name: "welcome" })}
            onDone={doUnlock}
          />
        </Shell>
      );
    case "locked":
      return (
        <Shell>
          <UnlockView
            email={phase.email}
            onUnlock={(password) => doUnlock(phase.email, password)}
            onErase={async () => {
              await eraseDevice();
              setPhase({ name: "welcome" });
            }}
          />
        </Shell>
      );
    case "unlocked":
      return (
        <VaultView
          email={phase.email}
          vaultKey={phase.vaultKey}
          items={phase.items}
          sessionToken={phase.sessionToken}
          offline={phase.offline}
          onItemsChange={(items) => setPhase({ ...phase, items })}
          onLock={lock}
        />
      );
  }
}

// ---------------------------------------------------------------------------
// Layout + shared bits
// ---------------------------------------------------------------------------

function Shell({ children }: { children?: React.ReactNode }) {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-8 p-6">
      <div className="flex items-center gap-3 select-none">
        <FinchLogo className="h-9 w-9" />
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Finch</h1>
          <p className="text-xs text-muted">zero-knowledge password manager</p>
        </div>
      </div>
      {children}
    </main>
  );
}

export function FinchLogo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <circle cx="16" cy="16" r="15" fill="var(--accent-soft)" stroke="var(--accent)" />
      {/* A tiny finch: body, head, beak, wing */}
      <path
        d="M9 20c0-5 3.5-8.5 8-8.5 2.6 0 4.6 1.2 5.8 3l3.2.8-2.6 1.7c.1.5.1 1 .1 1.5 0 4-3.2 6.5-7.5 6.5S9 23 9 20z"
        fill="var(--accent)"
      />
      <circle cx="20.6" cy="14.6" r="0.9" fill="var(--background)" />
      <path d="M12 19.5c1.8-.7 4.5-.5 6 .8-2 1.5-4.8 1.3-6-.8z" fill="var(--background)" opacity="0.35" />
    </svg>
  );
}

export function Button({
  children,
  variant = "primary",
  className = "",
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost" | "danger";
}) {
  const styles = {
    primary:
      "bg-accent text-background font-medium hover:brightness-110 disabled:opacity-40",
    ghost: "border border-edge text-foreground hover:bg-surface-2 disabled:opacity-40",
    danger: "border border-danger/50 text-danger hover:bg-danger/10 disabled:opacity-40",
  }[variant];
  return (
    <button
      className={`rounded-lg px-4 py-2 text-sm transition cursor-pointer ${styles} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] text-muted">{hint}</span> : null}
    </label>
  );
}

export const inputCls =
  "w-full rounded-lg border border-edge bg-surface px-3 py-2 text-sm outline-none focus:border-accent placeholder:text-muted/60";

function Card({ children, wide = false }: { children: React.ReactNode; wide?: boolean }) {
  return (
    <div
      className={`glass w-full ${wide ? "max-w-xl" : "max-w-sm"} rounded-2xl p-6`}
    >
      {children}
    </div>
  );
}

function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">
      {message}
    </p>
  );
}

// ---------------------------------------------------------------------------
// Auth views
// ---------------------------------------------------------------------------

function WelcomeView({ onCreate, onSignIn }: { onCreate: () => void; onSignIn: () => void }) {
  return (
    <Card>
      <div className="flex flex-col gap-3">
        <p className="text-sm text-muted">
          Your vault is encrypted on this device with keys derived from your master
          password <em>and</em> a Secret Key. The server only ever stores ciphertext.
        </p>
        <Button onClick={onCreate}>Create a new account</Button>
        <Button variant="ghost" onClick={onSignIn}>
          Sign in with my Secret Key
        </Button>
      </div>
    </Card>
  );
}

function SignupView({
  onBack,
  onDone,
}: {
  onBack: () => void;
  onDone: (email: string, password: string, secretKey: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const strength = password ? passwordScore(password) : null;
  const valid = email.includes("@") && password.length >= 10 && password === confirm;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError(null);
    try {
      const { secretKey } = await signup(email.toLowerCase(), password);
      onDone(email.toLowerCase(), password, secretKey);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Signup failed");
      setBusy(false);
    }
  }

  return (
    <Card>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <h2 className="text-lg font-medium">Create your account</h2>
        <Field label="Email">
          <input
            className={inputCls}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            autoFocus
          />
        </Field>
        <Field
          label="Master password"
          hint="At least 10 characters. It never leaves this device — there is no reset."
        >
          <input
            className={inputCls}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          {strength ? <StrengthMeter score={strength.score} label={strength.label} /> : null}
        </Field>
        <Field label="Confirm master password">
          <input
            className={inputCls}
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </Field>
        <ErrorNote message={error} />
        <div className="flex gap-2">
          <Button type="button" variant="ghost" onClick={onBack} disabled={busy}>
            Back
          </Button>
          <Button type="submit" className="flex-1" disabled={!valid || busy}>
            {busy ? "Deriving keys…" : "Create account"}
          </Button>
        </div>
      </form>
    </Card>
  );
}

export function StrengthMeter({ score, label }: { score: number; label: string }) {
  const colors = ["bg-danger", "bg-danger", "bg-accent", "bg-success", "bg-success"];
  return (
    <div className="mt-2 flex items-center gap-2">
      <div className="flex h-1.5 flex-1 gap-1">
        {[0, 1, 2, 3].map((i) => (
          <div
            key={i}
            className={`flex-1 rounded-full ${i < score ? colors[score] : "bg-surface-2"}`}
          />
        ))}
      </div>
      <span className="text-[11px] text-muted">{label}</span>
    </div>
  );
}

function EmergencyKitView({
  email,
  secretKey,
  onConfirm,
}: {
  email: string;
  secretKey: string;
  onConfirm: () => void;
}) {
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  return (
    <Card wide>
      <div className="flex flex-col gap-4">
        <h2 className="text-lg font-medium">Your Emergency Kit</h2>
        <p className="text-sm text-muted">
          This Secret Key was generated on your device and is <strong>not stored on the
          server</strong>. You&apos;ll need it to sign in on a new device. If you lose both it
          and this device, your data is unrecoverable — that&apos;s the design.
        </p>

        <div id="emergency-kit-card" className="rounded-xl border border-edge bg-surface-2 p-5">
          <div className="mb-3 flex items-center gap-2">
            <FinchLogo className="h-6 w-6" />
            <strong>Finch Emergency Kit</strong>
          </div>
          <dl className="grid grid-cols-[110px_1fr] gap-y-2 text-sm">
            <dt className="text-muted">Email</dt>
            <dd className="font-mono">{email}</dd>
            <dt className="text-muted">Secret Key</dt>
            <dd className="font-mono text-accent tracking-wide break-all">{secretKey}</dd>
            <dt className="text-muted">Master password</dt>
            <dd className="italic text-muted">write it here after printing — never digitally</dd>
          </dl>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button variant="ghost" onClick={() => window.print()}>
            Print / save as PDF
          </Button>
          <Button
            variant="ghost"
            onClick={() => navigator.clipboard.writeText(secretKey)}
          >
            Copy Secret Key
          </Button>
        </div>

        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            checked={saved}
            onChange={(e) => setSaved(e.target.checked)}
            className="mt-0.5 accent-[var(--accent)]"
          />
          I&apos;ve saved my Emergency Kit somewhere safe (printed or in another vault).
        </label>

        <Button
          disabled={!saved || busy}
          onClick={() => {
            setBusy(true);
            onConfirm();
          }}
        >
          {busy ? "Opening vault…" : "Open my vault"}
        </Button>
      </div>
    </Card>
  );
}

function SignInView({
  onBack,
  onDone,
}: {
  onBack: () => void;
  onDone: (email: string, password: string) => Promise<void>;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await signInNewDevice(email.toLowerCase(), password, secretKey.trim());
      await onDone(email.toLowerCase(), password);
    } catch (err) {
      setError(
        err instanceof Error && err.message.includes("Authentication")
          ? "Sign-in failed. Check your email, master password and Secret Key."
          : err instanceof Error
            ? err.message
            : "Sign-in failed",
      );
      setBusy(false);
    }
  }

  return (
    <Card>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <h2 className="text-lg font-medium">Sign in on this device</h2>
        <Field label="Email">
          <input
            className={inputCls}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Master password">
          <input
            className={inputCls}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
        <Field label="Secret Key" hint="From your Emergency Kit, e.g. F1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX">
          <input
            className={`${inputCls} font-mono`}
            value={secretKey}
            onChange={(e) => setSecretKey(e.target.value)}
            placeholder="F1-…"
          />
        </Field>
        <ErrorNote message={error} />
        <div className="flex gap-2">
          <Button type="button" variant="ghost" onClick={onBack} disabled={busy}>
            Back
          </Button>
          <Button type="submit" className="flex-1" disabled={busy}>
            {busy ? "Authenticating…" : "Sign in"}
          </Button>
        </div>
      </form>
    </Card>
  );
}

function UnlockView({
  email,
  onUnlock,
  onErase,
}: {
  email: string;
  onUnlock: (password: string) => Promise<void>;
  onErase: () => Promise<void>;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await onUnlock(password);
    } catch {
      // A wrong password surfaces as an AES-GCM unwrap failure — by design
      // there is no oracle that says which of the two secrets was wrong.
      setError("Couldn't unlock the vault. Wrong master password?");
      setBusy(false);
    }
  }

  return (
    <Card>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <h2 className="text-lg font-medium">Vault locked</h2>
        <p className="text-sm text-muted">{email}</p>
        <Field label="Master password">
          <input
            className={inputCls}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
          />
        </Field>
        <ErrorNote message={error} />
        <Button type="submit" disabled={busy || !password}>
          {busy ? "Deriving keys…" : "Unlock"}
        </Button>
        <button
          type="button"
          onClick={onErase}
          className="text-xs text-muted underline-offset-2 hover:text-danger hover:underline cursor-pointer"
        >
          Erase this device (keeps the server copy)
        </button>
      </form>
    </Card>
  );
}
