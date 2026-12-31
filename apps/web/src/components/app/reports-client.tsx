"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Download, FileText, Plus, Trash2 } from "lucide-react";
import type { ReportSummary, Scan } from "@/lib/types";
import { formatDate, pluralize } from "@/lib/format";
import { describeError, proxySend } from "@/lib/api-client";
import { Button, FieldError, Input, Label, useToast } from "@/components/ui";
import { Checkbox, ConfirmDialog, Disclosure } from "@/components/ui/extras";

const FORMATS: { id: "markdown" | "html" | "json"; label: string; ext: string }[] = [
  { id: "markdown", label: "Markdown (.md)", ext: "md" },
  { id: "html", label: "HTML (.html)", ext: "html" },
  { id: "json", label: "JSON (.json)", ext: "json" },
];

export function CreateReportForm({ scans, aiConfigured }: { scans: Scan[]; aiConfigured: boolean }) {
  const router = useRouter();
  const { toast } = useToast();
  const [title, setTitle] = useState("");
  const [subtitle, setSubtitle] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [formats, setFormats] = useState<string[]>(["markdown", "html"]);
  const [aiSummary, setAiSummary] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const completed = scans.filter((s) => s.status === "completed");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim()) return setError("Give the report a title.");
    if (selected.length === 0) return setError("Select at least one scan.");
    if (formats.length === 0) return setError("Select at least one format.");
    setBusy(true);
    setError(null);
    try {
      const r = await proxySend<ReportSummary>("POST", "/reports", { title: title.trim(), subtitle: subtitle.trim(), scan_ids: selected, formats, include_ai_summary: aiSummary });
      toast({ title: "Report generated", description: `${r.title} · ${pluralize(selected.length, "scan")}`, tone: "success" });
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div>
        <Label htmlFor="report-title">Title</Label>
        <Input id="report-title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Quarterly security summary" maxLength={200} />
      </div>
      <div>
        <Label htmlFor="report-subtitle">Subtitle (optional)</Label>
        <Input id="report-subtitle" value={subtitle} onChange={(e) => setSubtitle(e.target.value)} placeholder="Prepared for management" maxLength={500} />
      </div>
      <div>
        <div className="mb-1.5 text-sm font-medium text-ink">Scans to include</div>
        {completed.length === 0 ? <p className="text-xs text-ink-muted">Complete a scan first.</p> : null}
        <ul className="max-h-56 space-y-1 overflow-y-auto rounded-lg border border-line p-2">
          {completed.map((s) => (
            <li key={s.id}>
              <Checkbox checked={selected.includes(s.id)} onChange={(v) => setSelected((prev) => (v ? [...prev, s.id] : prev.filter((x) => x !== s.id)))} label={<span>{s.target} · {s.score ?? "—"}/100 · {formatDate(s.finished_at || s.created_at)}</span>} />
            </li>
          ))}
        </ul>
      </div>
      <div>
        <div className="mb-1.5 text-sm font-medium text-ink">Formats</div>
        <div className="flex flex-wrap gap-4">
          {FORMATS.map((f) => <Checkbox key={f.id} checked={formats.includes(f.id)} onChange={(v) => setFormats((prev) => (v ? [...prev, f.id] : prev.filter((x) => x !== f.id)))} label={f.label} />)}
        </div>
      </div>
      <div className="rounded-lg border border-line bg-canvas/40 p-3">
        <Checkbox checked={aiSummary} onChange={setAiSummary} disabled={!aiConfigured} label="Add an AI-written executive summary" />
        <p className="mt-1 text-xs text-ink-muted">{aiConfigured ? "Sends redacted findings to your configured provider. The summary is labelled as AI-generated in the report." : "Requires an AI provider in Settings."}</p>
      </div>
      {error ? <FieldError>{error}</FieldError> : null}
      <div className="flex justify-end">
        <Button type="submit" loading={busy}><Plus aria-hidden /> Generate report</Button>
      </div>
    </form>
  );
}

export function ReportRow({ report }: { report: ReportSummary }) {
  const router = useRouter();
  const { toast } = useToast();
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
      <div className="min-w-0">
        <div className="flex items-center gap-2"><FileText className="h-4 w-4 text-accent" aria-hidden /><span className="font-medium text-ink">{report.title}</span></div>
        <div className="text-xs text-ink-muted">{report.subtitle || "No subtitle"} · {pluralize(report.scan_ids.length, "scan")} · {formatDate(report.generated_at)}{report.ai_summary_included ? " · AI summary" : ""}</div>
        <Disclosure summary={`Includes ${report.scan_ids.map((id) => id.replace(/^scn_/, "")).join(", ")}`} className="mt-2 w-fit min-w-[240px]">
          <p className="text-[11px] text-ink-muted">Scan identifiers</p>
          <ul className="mt-1 space-y-0.5 font-mono text-[11px]">{report.scan_ids.map((id) => <li key={id}>{id}</li>)}</ul>
        </Disclosure>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {report.formats.map((f) => {
          const meta = FORMATS.find((x) => x.id === f);
          return (
            <a key={f} href={`/api/v1/reports/${report.id}/download?format=${f}`} className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong px-3 py-1.5 text-xs font-medium text-ink hover:bg-surface-3">
              <Download className="h-3.5 w-3.5" aria-hidden /> {meta?.label || f}
            </a>
          );
        })}
        <ConfirmDialog
          title="Delete this report?"
          description="The generated document is removed permanently."
          confirmLabel="Delete report"
          onConfirm={async () => {
            await proxySend<void>("DELETE", `/reports/${report.id}`);
            toast({ title: "Report deleted", tone: "info" });
            router.refresh();
          }}
          trigger={<Button size="sm" variant="ghost" className="text-rose-300 hover:bg-rose-500/10 hover:text-rose-200" aria-label={`Delete ${report.title}`}><Trash2 aria-hidden /></Button>}
        />
      </div>
    </li>
  );
}
