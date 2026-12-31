import Link from "next/link";
import { Activity, Download } from "lucide-react";
import { api } from "@/lib/api";
import { formatPercent, gradeClass, pluralize, relativeDate, SCAN_STATUS_CLASS, SCAN_STATUS_LABEL, scansInProgress } from "@/lib/format";
import { ButtonLink, Card, EmptyState, PageHeader, Pill, Table, Td, Th } from "@/components/ui";
import { ProgressRefresher } from "@/components/app/progress-refresher";
import { ScanFilterSelect, ScanRowActions } from "@/components/app/scan-controls";

export const dynamic = "force-dynamic";

export const metadata = { title: "Scans" };

type Search = Promise<Record<string, string | string[] | undefined>>;

export default async function ScansPage({ searchParams }: { searchParams: Search }) {
  const params = await searchParams;
  const filter = typeof params.status === "string" ? params.status : "";
  const scans = await api.scans({ limit: 200 });
  const shown = filter ? scans.filter((s) => s.status === filter) : scans;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scans"
        description="Every audit run with its deterministic score, check coverage and findings. Scores never come from AI."
        actions={
          <>
            <ScanFilterSelect value={filter} />
            <ButtonLink href="/api/v1/scans/export?format=csv" variant="outline"><Download aria-hidden /> Export CSV</ButtonLink>
            <ButtonLink href="/api/v1/scans/export?format=json" variant="ghost"><Download aria-hidden /> JSON</ButtonLink>
          </>
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-muted">{pluralize(shown.length, "scan")}{filter ? ` with status ${SCAN_STATUS_LABEL[filter] || filter}` : ""}{scansInProgress(scans) ? ` · ${scansInProgress(scans)} in progress` : ""}</p>
        <ProgressRefresher targets={scans.map((s) => ({ id: s.id, status: s.status, path: `/scans/${s.id}` }))} />
      </div>
      {shown.length === 0 ? (
        <EmptyState icon={<Activity />} title={filter ? "No scans with this status" : "No scans yet"} description="Start a scan from an asset's row on the Websites, Repositories or Devices page." />
      ) : (
        <Card>
          <Table head={<><Th>Target</Th><Th>Type</Th><Th>Status</Th><Th>Score</Th><Th>Coverage</Th><Th>Findings</Th><Th>Finished</Th><Th className="text-right">Actions</Th></>}>
            {shown.map((s) => (
              <tr key={s.id}>
                <Td>
                  <Link href={`/scans/${s.id}`} className="font-medium text-ink hover:text-accent">{s.target}</Link>
                  {s.extended ? <Pill tone="violet" className="ml-2">Extended</Pill> : null}
                  {s.demo ? <Pill tone="violet" className="ml-2">Demo</Pill> : null}
                  {s.error ? <div className="mt-0.5 max-w-md truncate text-xs text-rose-300" title={s.error}>{s.error}</div> : null}
                </Td>
                <Td className="text-xs text-ink-muted">{s.type === "github_repository" ? "Repository" : s.type === "device" ? "Device" : "Website"}</Td>
                <Td><span className={`rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${SCAN_STATUS_CLASS[s.status] || ""}`}>{SCAN_STATUS_LABEL[s.status] || s.status}</span></Td>
                <Td className={`font-semibold tabular-nums ${gradeClass(s.grade)}`}>{s.score === null ? "—" : `${s.score} · ${s.grade}`}</Td>
                <Td className="tabular-nums text-ink-muted">{formatPercent(s.coverage)}</Td>
                <Td className="tabular-nums">{s.findings_total === 0 ? <span className="text-ink-subtle">0</span> : pluralize(s.findings_total, "finding")}</Td>
                <Td className="text-xs text-ink-muted">{relativeDate(s.finished_at || s.created_at)}</Td>
                <Td className="text-right"><ScanRowActions scan={s} /></Td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      <p className="text-xs text-ink-subtle">Exports contain scan metadata only. Use the Reports page for formatted documents with findings.</p>
    </div>
  );
}
