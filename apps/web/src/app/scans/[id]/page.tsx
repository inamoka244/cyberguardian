import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, Bot, ExternalLink, ShieldCheck } from "lucide-react";
import { api, ApiRequestError } from "@/lib/api";
import type { CheckResultView, ScanDetail as ScanDetailType } from "@/lib/types";
import { CHECK_STATUS_LABEL, formatPercent, pluralize, SEVERITY_LABEL, SEVERITY_ORDER } from "@/lib/format";
import { ButtonLink, Card, CardBody, CardHeader, Pill, ScoreRing } from "@/components/ui";
import { EvidenceView, StatusIcon } from "@/components/app/evidence";
import { Disclosure } from "@/components/ui/extras";
import { ProgressRefresher } from "@/components/app/progress-refresher";
import { ComparePanel, SummarizeButton } from "@/components/app/scan-controls";

export const dynamic = "force-dynamic";

const STATUS_RANK: Record<string, number> = { fail: 0, warning: 1, error: 2, unknown: 3, pass: 4, not_supported: 5 };
const STATUS_ORDER = ["pass", "fail", "warning", "unknown", "not_supported", "error"] as const;

export default async function ScanDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let scan: ScanDetailType;
  try {
    scan = await api.scan(id);
  } catch (err) {
    if (err instanceof ApiRequestError && err.status === 404) notFound();
    throw err;
  }
  const [others, settings] = await Promise.all([api.scans({ asset_id: scan.asset_id, limit: 100 }), api.settings().catch(() => null)]);
  const candidates = others
    .filter((s) => s.id !== scan.id && s.status === "completed" && (s.finished_at || s.created_at) < (scan.finished_at || scan.created_at))
    .sort((a, b) => (b.finished_at || b.created_at).localeCompare(a.finished_at || a.created_at))
    .map((s) => ({ id: s.id, finishedAt: s.finished_at, score: s.score }));
  const aiConfigured = settings?.ai.configured ?? false;
  const inProgress = ["queued", "running", "waiting_for_agent"].includes(scan.status);
  const results = [...(scan.results || [])].sort(byImportance);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link href="/scans" className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-accent"><ArrowLeft className="h-3.5 w-3.5" aria-hidden /> All scans</Link>
          <h1 className="mt-1 flex flex-wrap items-center gap-3 text-2xl font-semibold tracking-tight">
            {scan.target}
            <ScanStatusPill status={scan.status} />
            {scan.extended ? <Pill tone="violet">Extended</Pill> : null}
            {scan.demo ? <Pill tone="violet">Demo data</Pill> : null}
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            {scan.type === "github_repository" ? "Repository audit" : scan.type === "device" ? "Windows device audit" : "Website scan"}
            {scan.asset_name ? ` · ${scan.asset_name}` : ""} · Started {formatDateTime(scan.started_at || scan.created_at)}
            {scan.finished_at ? ` · Finished ${formatDateTime(scan.finished_at)}` : ""}
            {scan.scoring_version ? ` · Scoring ${scan.scoring_version}` : ""}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <ButtonLink href={`/findings?asset=${encodeURIComponent(scan.asset_id)}`} variant="outline"><ShieldCheck aria-hidden /> Findings for this asset</ButtonLink>
        </div>
      </div>

      <ProgressRefresher targets={[{ id: scan.id, status: scan.status, path: `/scans/${scan.id}` }]} />

      {scan.status === "failed" ? (
        <div role="alert" className="rounded-panel border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          <strong>This scan failed.</strong> {scan.error || "No error details were recorded."}
          {scan.status_counts && Object.values(scan.status_counts).some((n) => n > 0) ? " Partial results are shown below." : ""}
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
        <Card className="flex flex-col items-center px-6 py-6">
          <ScoreRing score={scan.score} grade={scan.grade} size={150} />
          <p className="mt-4 text-center text-xs text-ink-muted">
            {scan.score === null ? "No score: the scan did not complete enough checks." : "Weighted, deterministic score from the rules engine. Warnings count half."}
          </p>
          <dl className="mt-4 w-full space-y-1.5 text-xs">
            <Row label="Checks executed" value={String(scan.checks_total)} />
            <Row label="Coverage" value={formatPercent(scan.coverage)} />
            <Row label="Findings" value={String(scan.findings_total)} />
            <Row label="Checks passing" value={String(scan.status_counts?.pass ?? 0)} />
          </dl>
          {scan.checks_total ? <StatusBar counts={scan.status_counts} total={scan.checks_total} /> : null}
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader title="Compare with an earlier scan" description="Fixed, introduced and still-failing checks between two scans of the same asset." />
            <CardBody><ComparePanel scanId={scan.id} candidates={candidates} /></CardBody>
          </Card>
          <Card>
            <CardHeader title="AI summary" description="Optional. Sends redacted findings to your configured provider." />
            <CardBody>{scan.status === "completed" ? <SummarizeButton scanId={scan.id} configured={aiConfigured} /> : <p className="text-xs text-ink-muted">Available once the scan completes.</p>}</CardBody>
          </Card>
        </div>
      </div>

      <Card>
        <CardHeader
          title="Check results"
          description={inProgress ? "Results appear as the scan runs." : `${pluralize(results.length, "check")} · failures and warnings listed first`}
        />
        <div className="divide-y divide-line">
          {results.length === 0 ? (
            <p className="px-5 py-8 text-center text-sm text-ink-muted">{inProgress ? <span className="inline-flex items-center gap-2"><Bot className="h-4 w-4 animate-pulse text-accent" aria-hidden /> Scan in progress…</span> : "No check results were recorded."}</p>
          ) : null}
          {results.map((r) => <ResultRow key={r.check_id} result={r} />)}
        </div>
      </Card>
    </div>
  );
}

function ResultRow({ result }: { result: CheckResultView }) {
  const notable = result.status === "fail" || result.status === "warning";
  return (
    <div id={result.check_id} className={`px-5 py-3 ${notable ? "bg-rose-500/[0.04]" : ""}`}>
      <div className="flex flex-wrap items-start gap-3">
        <StatusIcon status={result.status} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-ink">{result.title || result.check_id}</span>
            {result.severity ? <span className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ring-1 ring-inset ${severityClass(result.severity)}`}>{SEVERITY_LABEL[result.severity]}</span> : null}
            <span className="text-[11px] uppercase tracking-wide text-ink-subtle">{CHECK_STATUS_LABEL[result.status] || result.status}</span>
            {result.confidence && result.confidence !== "high" ? <span className="text-[11px] text-amber-300">{result.confidence} confidence</span> : null}
          </div>
          <span className="font-mono text-[11px] text-ink-subtle">{result.check_id}</span>
          {result.observed ? <p className="mt-1 text-sm text-ink">{result.observed}</p> : null}
          {result.message ? <p className="mt-1 text-xs text-ink-muted">{result.message}</p> : null}
          {result.error ? <p className="mt-1 text-xs text-rose-300">Error: {result.error}</p> : null}
          {result.remediation ? (
            <p className="mt-1.5 text-xs text-ink-muted">
              <span className="font-medium text-ink">Fix:</span> {result.remediation.summary}
              {result.remediation.action_id ? <Link href="/remediation" className="ml-1 text-accent hover:underline">Automated fix available</Link> : null}
            </p>
          ) : null}
          {(result.evidence && Object.keys(result.evidence).length > 0) || result.references?.length ? (
            <Disclosure summary="Evidence and references" className="mt-2">
              <div className="space-y-3">
                <EvidenceView data={result.evidence} />
                {result.references?.length ? (
                  <ul className="space-y-1">
                    {result.references.map((ref) => (
                      <li key={ref}>
                        <a href={ref} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 break-all text-xs text-accent hover:underline">{ref} <ExternalLink className="h-3 w-3" aria-hidden /></a>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            </Disclosure>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function severityClass(severity: string): string {
  switch (severity) {
    case "critical":
      return "bg-[#b42318]/30 text-rose-200 ring-[#b42318]/50";
    case "high":
      return "bg-[#c4320a]/30 text-orange-200 ring-[#c4320a]/50";
    case "medium":
      return "bg-[#b54708]/30 text-amber-200 ring-[#b54708]/50";
    default:
      return "bg-[#1d4ed8]/30 text-blue-200 ring-[#1d4ed8]/50";
  }
}

function byImportance(a: CheckResultView, b: CheckResultView): number {
  const rank = (STATUS_RANK[a.status] ?? 9) - (STATUS_RANK[b.status] ?? 9);
  if (rank !== 0) return rank;
  const sev = SEVERITY_ORDER.indexOf(a.severity || "informational") - SEVERITY_ORDER.indexOf(b.severity || "informational");
  if (sev !== 0) return sev;
  return (a.title || a.check_id).localeCompare(b.title || b.check_id);
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between">
      <dt className="text-ink-muted">{label}</dt>
      <dd className="font-medium tabular-nums text-ink">{value}</dd>
    </div>
  );
}

const BAR_COLORS: Record<string, string> = { pass: "#34d399", fail: "#f87171", warning: "#fbbf24", unknown: "#94a3b8", not_supported: "#475569", error: "#cbd5e1" };

function StatusBar({ counts, total }: { counts: Record<string, number>; total: number }) {
  const segments = STATUS_ORDER.filter((s) => (counts[s] ?? 0) > 0);
  if (segments.length === 0 || total === 0) return null;
  return (
    <div className="mt-4 w-full">
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-surface-3" role="img" aria-label={segments.map((s) => `${counts[s]} ${CHECK_STATUS_LABEL[s]}`).join(", ")}>
        {segments.map((s) => (
          <div key={s} className="h-full" style={{ width: `${(counts[s] / total) * 100}%`, background: BAR_COLORS[s] }} />
        ))}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-ink-muted">
        {segments.map((s) => (
          <span key={s} className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm" style={{ background: BAR_COLORS[s] }} aria-hidden />{CHECK_STATUS_LABEL[s]} {counts[s]}</span>
        ))}
      </div>
    </div>
  );
}

function ScanStatusPill({ status }: { status: string }) {
  const tone = status === "completed" ? "success" : status === "failed" ? "danger" : status === "queued" ? "neutral" : "info";
  return <Pill tone={tone}>{status.replace(/_/g, " ")}</Pill>;
}

function formatDateTime(value: string): string {
  return new Date(value).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" });
}
