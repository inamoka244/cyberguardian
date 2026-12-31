"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { describeError, proxySend } from "@/lib/api-client";
import type { Finding } from "@/lib/types";
import { FINDING_STATUS_LABEL } from "@/lib/format";
import { Button, FieldError, Textarea, useToast } from "@/components/ui";

/** Filter selects that write to the URL so server components re-render with the new query. */
export function FindingsFilter({ current, scanners }: { current: { severity?: string; status?: string; scanner?: string }; scanners: string[] }) {
  const router = useRouter();
  function update(key: string, value: string) {
    const params = new URLSearchParams();
    const next = { ...current, [key]: value };
    for (const [k, v] of Object.entries(next)) if (v) params.set(k, v);
    const qs = params.toString();
    router.push(qs ? `/findings?${qs}` : "/findings");
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <FilterSelect label="Severity" value={current.severity || ""} onChange={(v) => update("severity", v)} options={[["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Info"]]} />
      <FilterSelect label="Status" value={current.status || ""} onChange={(v) => update("status", v)} options={[["all", "All statuses"], ...Object.entries(FINDING_STATUS_LABEL)]} />
      <FilterSelect label="Scanner" value={current.scanner || ""} onChange={(v) => update("scanner", v)} options={scanners.map((s) => [s, s])} />
      {Object.values(current).some(Boolean) ? <Button size="sm" variant="ghost" onClick={() => router.push("/findings")}>Clear filters</Button> : null}
    </div>
  );
}

function FilterSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <label className="relative inline-flex items-center">
      <span className="sr-only">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="h-9 appearance-none rounded-lg border border-line bg-surface pl-3 pr-8 text-sm text-ink focus:border-accent focus:outline-none">
        <option value="">{label}: all</option>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-ink-subtle" aria-hidden />
    </label>
  );
}

/** Changes a finding's workflow status, optionally with a note explaining the decision. */
export function FindingStatusControl({ finding, disabled }: { finding: Finding; disabled?: boolean }) {
  const router = useRouter();
  const { toast } = useToast();
  const [status, setStatus] = useState<string>(finding.status);
  const [note, setNote] = useState(finding.status_note || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(next: string) {
    setStatus(next);
    setBusy(true);
    setError(null);
    try {
      await proxySend<Finding>("PATCH", `/findings/${finding.id}`, { status: next, note: note.trim() || null });
      toast({ title: "Finding updated", description: FINDING_STATUS_LABEL[next] || next, tone: "success" });
      router.refresh();
    } catch (err) {
      setError(describeError(err));
      setStatus(finding.status);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative inline-flex items-center">
          <span className="sr-only">Finding status</span>
          <select value={status} disabled={disabled || busy} onChange={(e) => save(e.target.value)} className="h-8 appearance-none rounded-lg border border-line bg-surface pl-2.5 pr-7 text-xs text-ink focus:border-accent focus:outline-none disabled:opacity-60">
            {Object.entries(FINDING_STATUS_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-ink-subtle" aria-hidden />
        </label>
        {["accepted_risk", "false_positive", "resolved"].includes(status) ? (
          <Button size="sm" variant="outline" loading={busy} disabled={disabled} onClick={() => save(status)}>Save note</Button>
        ) : null}
      </div>
      {["accepted_risk", "false_positive", "resolved", "in_progress"].includes(status) ? (
        <Textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder={status === "accepted_risk" ? "Why is this risk accepted, and until when?" : "Note (optional)"} className="min-h-[60px] text-xs" />
      ) : null}
      {error ? <FieldError>{error}</FieldError> : null}
    </div>
  );
}
