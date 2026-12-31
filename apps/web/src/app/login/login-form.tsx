"use client";

import { useSearchParams } from "next/navigation";
import { useState } from "react";
import Link from "next/link";
import { Lock } from "lucide-react";
import { Button, FieldError, Input, Label } from "@/components/ui";

export function LoginForm() {
  const params = useSearchParams();
  const next = safeNext(params.get("next"));
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password }) });
      if (!res.ok) {
        const data = (await res.json().catch(() => ({})) as { detail?: string }).detail;
        throw new Error(data || `Sign-in failed (${res.status})`);
      }
      // Full navigation: the client router may have cached pre-login redirects for this route.
      window.location.replace(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="w-full max-w-sm space-y-5 rounded-panel border border-line bg-surface p-8 shadow-panel" noValidate>
      <div className="flex items-center gap-3">
        <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-accent to-violet text-white"><Lock className="h-5 w-5" aria-hidden /></span>
        <div>
          <h1 className="text-lg font-semibold">Sign in</h1>
          <p className="text-xs text-ink-muted">This CyberGuardian deployment is protected.</p>
        </div>
      </div>
      <div>
        <Label htmlFor="password">Password</Label>
        <Input id="password" name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus invalid={Boolean(error)} />
        <FieldError>{error}</FieldError>
      </div>
      <Button type="submit" className="w-full" loading={busy} disabled={!password}>Sign in</Button>
      <p className="text-center text-[11px] text-ink-subtle">Session lasts 12 hours. <Link href="/about" className="text-accent hover:underline">About CyberGuardian</Link></p>
    </form>
  );
}

function safeNext(value: string | null): string {
  return value && value.startsWith("/") && !value.startsWith("//") ? value : "/";
}
