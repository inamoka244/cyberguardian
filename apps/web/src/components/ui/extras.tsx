"use client";

import { useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import { Button, Dialog, DialogClose, DialogContent, DialogTrigger } from "@/components/ui";
import { cn } from "@/lib/format";

/* ----------------------------------------------------------- ConfirmDialog */

export function ConfirmDialog({ trigger, title, description, confirmLabel = "Confirm", tone = "danger", onConfirm }: {
  trigger: ReactNode;
  title: string;
  description?: ReactNode;
  confirmLabel?: string;
  tone?: "danger" | "primary";
  onConfirm: () => Promise<void> | void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      setOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setError(null); }}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title={title} description={description}>
        {error ? <p role="alert" className="mt-2 text-sm text-rose-300">{error}</p> : null}
        <div className="mt-4 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost" type="button">Cancel</Button>
          </DialogClose>
          <Button variant={tone} loading={busy} onClick={run}>{confirmLabel}</Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/* ----------------------------------------------------------------- Copy */

export function useCopy() {
  const [copied, setCopied] = useState(false);
  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
      return true;
    } catch {
      return false;
    }
  }
  return { copied, copy };
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const { copied, copy } = useCopy();
  return (
    <Button variant="ghost" size="icon" className="h-7 w-7" aria-label={label} onClick={() => copy(text)}>
      {copied ? <Check className="text-emerald-300" aria-hidden /> : <Copy aria-hidden />}
      <span className="sr-only">{copied ? "Copied" : label}</span>
    </Button>
  );
}

export function CodeBlock({ code, label }: { code: string; label?: string }) {
  return (
    <div className="relative rounded-lg border border-line bg-canvas/70">
      {label ? <div className="border-b border-line px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wide text-ink-subtle">{label}</div> : null}
      <pre className="overflow-x-auto p-3 pr-12 font-mono text-xs leading-relaxed text-ink">{code}</pre>
      <div className="absolute right-1.5 top-1.5">
        <CopyButton text={code} />
      </div>
    </div>
  );
}

/* --------------------------------------------------------------- Switch */

export function Switch({ checked, onChange, disabled, label }: { checked: boolean; onChange: (value: boolean) => void; disabled?: boolean; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn("relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-line transition-colors disabled:cursor-not-allowed disabled:opacity-60", checked ? "bg-accent" : "bg-surface-3")}
    >
      <span className={cn("absolute left-0.5 h-3.5 w-3.5 rounded-full bg-white shadow transition-transform", checked && "translate-x-4")} />
    </button>
  );
}

export function Checkbox({ checked, onChange, label, disabled }: { checked: boolean; onChange: (value: boolean) => void; label: ReactNode; disabled?: boolean }) {
  return (
    <label className={cn("flex items-start gap-2.5 text-sm", disabled ? "opacity-60" : "cursor-pointer")}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-line bg-canvas accent-[#5b8cff]" />
      <span>{label}</span>
    </label>
  );
}

/* -------------------------------------------------------------- Details */

export function Disclosure({ summary, children, className }: { summary: ReactNode; children: ReactNode; className?: string }) {
  return (
    <details className={cn("group rounded-lg border border-line bg-canvas/40", className)}>
      <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-xs font-medium text-ink-muted transition-colors hover:text-ink [&::-webkit-details-summary]:hidden">
        <Chevron />
        {summary}
      </summary>
      <div className="border-t border-line px-3 py-3">{children}</div>
    </details>
  );
}

function Chevron() {
  return (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5 shrink-0 transition-transform group-open:rotate-90" aria-hidden>
      <path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
