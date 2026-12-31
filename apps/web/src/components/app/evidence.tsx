// Renders check evidence as a readable key/value list. Safe for server and client components.
import { Fragment, type ReactNode } from "react";

export function EvidenceView({ data }: { data: Record<string, unknown> | null | undefined }) {
  const entries = Object.entries(data || {});
  if (entries.length === 0) return <p className="text-xs text-ink-subtle">No evidence recorded.</p>;
  return (
    <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[minmax(120px,220px)_1fr]">
      {entries.map(([key, value]) => (
        <Fragment key={key}>
          <dt className="break-all font-mono text-[11px] leading-5 text-ink-muted">{key}</dt>
          <dd className="min-w-0 text-xs leading-5 text-ink"><EvidenceValue value={value} /></dd>
        </Fragment>
      ))}
    </dl>
  );
}

export function EvidenceValue({ value }: { value: unknown }): ReactNode {
  if (value === null || value === undefined || value === "") return <span className="text-ink-subtle">—</span>;
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="text-ink-subtle">none</span>;
    if (value.every((v) => typeof v !== "object" || v === null)) {
      return <span className="flex flex-wrap gap-1">{value.map((v, i) => <span key={i} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px]">{String(v)}</span>)}</span>;
    }
    return <Nested value={value} />;
  }
  if (typeof value === "object") return <Nested value={value} />;
  if (typeof value === "boolean") return <span>{value ? "true" : "false"}</span>;
  if (typeof value === "number") return <span className="font-mono tabular-nums">{value}</span>;
  const text = String(value);
  if (/^https?:\/\/\S+$/.test(text)) {
    return (
      <a href={text} target="_blank" rel="noopener noreferrer" className="break-all text-accent hover:underline">
        {text}
      </a>
    );
  }
  return <span className="break-words whitespace-pre-wrap">{text}</span>;
}

function Nested({ value }: { value: unknown }) {
  return <pre className="overflow-x-auto rounded-md bg-canvas/60 p-2 font-mono text-[11px] leading-5 text-ink-muted">{JSON.stringify(value, null, 2)}</pre>;
}

export function StatusIcon({ status }: { status: string }) {
  const map: Record<string, { symbol: string; className: string; label: string }> = {
    pass: { symbol: "✓", className: "text-emerald-300", label: "Passed" },
    fail: { symbol: "✕", className: "text-rose-300", label: "Failed" },
    warning: { symbol: "!", className: "text-amber-300", label: "Warning" },
    unknown: { symbol: "?", className: "text-slate-400", label: "Unknown" },
    not_supported: { symbol: "–", className: "text-slate-500", label: "Not supported" },
    error: { symbol: "⚠", className: "text-slate-400", label: "Error" },
  };
  const s = map[status] || map.unknown;
  return (
    <span className={`inline-flex h-5 w-5 items-center justify-center rounded-full border border-line bg-surface-2 text-[11px] font-bold ${s.className}`} role="img" aria-label={s.label}>
      <span aria-hidden>{s.symbol}</span>
    </span>
  );
}
