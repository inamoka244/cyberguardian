import Link from "next/link";
import { Download, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { formatDate, FINDING_STATUS_LABEL, sortFindings } from "@/lib/format";
import { ButtonLink, Card, ConfidenceDot, EmptyState, PageHeader, Pill, SeverityBadge } from "@/components/ui";
import { Disclosure } from "@/components/ui/extras";
import { EvidenceView } from "@/components/app/evidence";
import { FindingStatusControl, FindingsFilter } from "@/components/app/findings-client";

export const dynamic = "force-dynamic";

export const metadata = { title: "Findings" };

type Search = Promise<Record<string, string | string[] | undefined>>;

export default async function FindingsPage({ searchParams }: { searchParams: Search }) {
  const params = await searchParams;
  const pick = (k: string) => (typeof params[k] === "string" ? (params[k] as string) : "");
  const current = { asset: pick("asset"), severity: pick("severity"), status: pick("status"), scanner: pick("scanner") };
  const query = { status: current.status === "all" ? "" : current.status || "open" };
  const [findings, assets] = await Promise.all([api.findings({ asset_id: current.asset, severity: current.severity, status: query.status, scanner: current.scanner, limit: 500 }), api.assets()]);
  const scanners = [...new Set(findings.map((f) => f.scanner))].sort();
  const sorted = sortFindings(findings);
  const assetName = assets.find((a) => a.id === current.asset)?.name;
  const openCount = sorted.filter((f) => f.status === "open").length;
  const remediable = sorted.filter((f) => f.remediation_available && f.status === "open").length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Findings"
        description="Evidence-based issues from every scan, with deterministic severity separate from confidence. AI can explain and prioritize them but never creates or scores them."
        actions={
          <>
            <ButtonLink href={`/api/v1/findings/export?format=csv&status=${query.status || "open"}`} variant="outline"><Download aria-hidden /> Export CSV</ButtonLink>
            <ButtonLink href={`/api/v1/findings/export?format=json&status=${query.status || "open"}`} variant="ghost"><Download aria-hidden /> JSON</ButtonLink>
          </>
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <FindingsFilter current={{ severity: current.severity, status: current.status === "all" ? "all" : current.status || "open", scanner: current.scanner }} scanners={scanners} />
        <p className="text-sm text-ink-muted">
          {sorted.length} shown{assetName ? ` for ${assetName}` : ""}{openCount ? ` · ${openCount} open` : ""}{remediable ? ` · ${remediable} with automated fix` : ""}
        </p>
      </div>

      {sorted.length === 0 ? (
        <EmptyState icon={<ShieldAlert />} title="No matching findings" description="Nothing matches these filters. Run a scan or widen the filters." />
      ) : (
        <Card className="divide-y divide-line">
          {sorted.map((f) => <FindingRow key={f.id} finding={f} />)}
        </Card>
      )}
    </div>
  );
}

function FindingRow({ finding: f }: { finding: Awaited<ReturnType<typeof api.findings>>[number] }) {
  const muted = f.status !== "open";
  return (
    <article id={f.id} className={`scroll-mt-20 px-5 py-4 ${muted ? "opacity-70" : ""}`}>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <h2 className="text-sm font-semibold text-ink">{f.title}</h2>
            {f.demo ? <Pill tone="violet">Demo</Pill> : null}
            {f.remediation_available && f.status === "open" ? <Pill tone="violet">Auto-fix available</Pill> : null}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-muted">
            <Link href={`/findings?asset=${encodeURIComponent(f.asset_id)}`} className="text-accent hover:underline">{f.asset_label}</Link>
            <span className="font-mono text-ink-subtle">{f.check_id}</span>
            <span>{f.scanner}</span>
            <ConfidenceDot confidence={f.confidence} />
            <span>Detected {formatDate(f.detected_at)}</span>
          </div>
          <p className="mt-2 text-sm text-ink">{f.description}</p>
          {f.observed ? <p className="mt-1 text-xs text-ink-muted"><span className="font-medium text-ink">Observed:</span> {f.observed}</p> : null}
          {f.status !== "open" && f.status_note ? <p className="mt-1 text-xs text-ink-muted"><span className="font-medium text-ink">{FINDING_STATUS_LABEL[f.status]}:</span> {f.status_note}</p> : null}
          <Disclosure summary="Evidence, remediation and references" className="mt-3">
            <div className="space-y-4">
              {f.remediation ? (
                <div>
                  <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-ink-subtle">Recommended remediation</h3>
                  <p className="text-xs leading-5 text-ink">{f.remediation}</p>
                  {f.manual_steps.length ? (
                    <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs leading-5 text-ink-muted">
                      {f.manual_steps.map((s, i) => <li key={i}>{s}</li>)}
                    </ol>
                  ) : null}
                  {f.remediation_action_id ? <Link href="/remediation" className="mt-2 inline-block text-xs text-accent hover:underline">Go to remediation</Link> : null}
                </div>
              ) : null}
              <div>
                <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-ink-subtle">Evidence</h3>
                <EvidenceView data={f.evidence} />
              </div>
              {f.references.length ? (
                <div>
                  <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-ink-subtle">References</h3>
                  <ul className="space-y-0.5">
                    {f.references.map((r) => <li key={r}><a href={r} target="_blank" rel="noopener noreferrer" className="break-all text-xs text-accent hover:underline">{r}</a></li>)}
                  </ul>
                </div>
              ) : null}
              <Link href={`/scans/${f.scan_id}`} className="text-xs text-accent hover:underline">View the scan that found this</Link>
            </div>
          </Disclosure>
        </div>
        <div className="w-full sm:w-64"><FindingStatusControl finding={f} disabled={f.demo} /></div>
      </div>
    </article>
  );
}
