import Link from "next/link";
import { ArrowRight, Bot, Globe, Laptop, ListChecks, ShieldCheck, Wrench } from "lucide-react";
import { api } from "@/lib/api";
import { formatDate, gradeClass, pluralize, relativeDate, SEVERITY_COLOR } from "@/lib/format";
import { Card, CardBody, CardHeader, Pill, ScoreRing, SeverityBadge, Stat, Table, Th, Td } from "@/components/ui";
import { SeverityChart } from "@/components/app/severity-chart";
import { ScanButton } from "@/components/app/scan-button";

export const dynamic = "force-dynamic";

export default async function DashboardPage() {
  const data = await api.dashboard();
  const assets = await api.assets();
  const devices = await api.devices();
  const hasData = assets.length > 0;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <p className="mt-1 text-sm text-ink-muted">Your security posture at a glance, computed from stored scan evidence.</p>
      </div>
      {data.demo ? (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm text-amber-200" role="status">
          <strong>Demo workspace.</strong> These assets and findings are labelled example data, not real scan results. Add your own assets to see real results.
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
        <Card className="flex flex-col items-center justify-center px-6 py-6">
          <ScoreRing score={data.overall_score} grade={data.grade} size={150} />
          <p className="mt-4 text-center text-xs text-ink-muted">
            {data.overall_score === null
              ? "Run your first scan to calculate a security score. Scores come from a deterministic rules engine, never from AI."
              : `Average of the latest score of each scanned asset (${pluralize(data.assets.scanned, "asset")}). Deterministic scoring policy v1.0.`}
          </p>
        </Card>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Stat label="Assets monitored" value={data.assets.total} hint={`${data.assets.websites} websites · ${data.assets.repositories} repos · ${data.assets.devices} devices`} />
          <Stat label="Open findings" value={data.open_findings.total} tone={data.open_findings.total > 0 ? "danger" : "default"} hint={`${data.open_findings.remediable} can be fixed automatically`} />
          <Stat label="Devices" value={data.devices.paired} hint={`${data.devices.online} online now`} />
          <Stat label="AI assistant" value={data.ai.configured ? (data.ai.reachable === false ? "Unreachable" : "Ready") : "Not set up"} tone={data.ai.configured && data.ai.reachable !== false ? "success" : "default"} hint={data.ai.configured ? `${data.ai.provider} · ${data.ai.reachable === false ? data.ai.detail : "connection OK"}` : "Configure a provider in Settings"} />
        </div>
      </div>

      {!hasData ? (
        <Card className="border-dashed border-line-strong bg-surface/50">
          <CardBody className="flex flex-col items-center py-12 text-center">
            <ShieldCheck className="mb-3 h-8 w-8 text-accent" aria-hidden />
            <h2 className="text-lg font-semibold">Start by adding something to protect</h2>
            <p className="mt-1 max-w-xl text-sm text-ink-muted">
              CyberGuardian audits Windows devices, public websites and GitHub repositories. Add an asset, run a scan, and the dashboard fills with real, evidence-based findings.
            </p>
            <div className="mt-6 grid gap-3 sm:grid-cols-3">
              {[
                { href: "/websites", icon: Globe, title: "Add a website", text: "TLS, headers, cookies, email authentication" },
                { href: "/repositories", icon: ShieldCheck, title: "Audit a repository", text: "Dependencies, secrets, workflows, branch protection" },
                { href: "/devices", icon: Laptop, title: "Connect a Windows device", text: "Defender, firewall, BitLocker, updates and more" },
              ].map(({ href, icon: Icon, title, text }) => (
                <Link key={href} href={href} className="group rounded-panel border border-line bg-surface p-4 text-left transition-colors hover:border-accent/50">
                  <Icon className="h-5 w-5 text-accent" aria-hidden />
                  <div className="mt-2 text-sm font-semibold">{title}</div>
                  <div className="mt-0.5 text-xs text-ink-muted">{text}</div>
                </Link>
              ))}
            </div>
          </CardBody>
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
          <Card>
            <CardHeader title="Open findings by severity" description="Current open findings across all assets" />
            <CardBody>
              {data.open_findings.total === 0 ? (
                <p className="py-8 text-center text-sm text-ink-muted">No open findings. Run a scan to check for new issues.</p>
              ) : (
                <SeverityChart bySeverity={data.open_findings.by_severity} />
              )}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Recommended actions" description="Highest impact first, from the rules engine" />
            <CardBody className="space-y-3">
              {data.recommended_actions.length === 0 ? <p className="text-sm text-ink-muted">Nothing to do right now.</p> : null}
              {data.recommended_actions.map((a) => (
                <Link key={a.finding_id} href={`/findings?asset=${encodeURIComponent(a.asset_id)}#${a.finding_id}`} className="block rounded-lg border border-line bg-canvas/40 p-3 transition-colors hover:border-accent/40">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    {a.remediation_available ? <Pill tone="violet">Auto-fix available</Pill> : null}
                  </div>
                  <div className="mt-2 text-sm font-medium">{a.title}</div>
                  <div className="mt-0.5 text-xs text-ink-muted">{a.asset}</div>
                </Link>
              ))}
              <Link href="/remediation" className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">
                <Wrench className="h-3.5 w-3.5" aria-hidden /> Open remediation
              </Link>
            </CardBody>
          </Card>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Recent scans" actions={<Link href="/scans" className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">All scans <ArrowRight className="h-3.5 w-3.5" aria-hidden /></Link>} />
          {data.recent_scans.length === 0 ? (
            <CardBody><p className="text-sm text-ink-muted">No scans yet.</p></CardBody>
          ) : (
            <Table
              head={
                <>
                  <Th>Target</Th>
                  <Th>Status</Th>
                  <Th>Score</Th>
                  <Th>When</Th>
                </>
              }
            >
              {data.recent_scans.slice(0, 6).map((s) => (
                <tr key={s.id}>
                  <Td>
                    <Link href={`/scans/${s.id}`} className="font-medium text-ink hover:text-accent">{s.target}</Link>
                    <div className="text-xs text-ink-subtle">{s.type === "github_repository" ? "repository" : s.type}</div>
                  </Td>
                  <Td>
                    <Pill tone={s.status === "completed" ? "success" : s.status === "failed" ? "danger" : "info"}>{s.status.replace(/_/g, " ")}</Pill>
                  </Td>
                  <Td className={`font-semibold tabular-nums ${gradeClass(s.grade)}`}>{s.score ?? "—"}</Td>
                  <Td className="text-ink-muted">{relativeDate(s.finished_at || s.created_at)}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
        <Card>
          <CardHeader title="Assets" actions={<Link href="/websites" className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">Manage <ArrowRight className="h-3.5 w-3.5" aria-hidden /></Link>} />
          <Table head={<><Th>Asset</Th><Th>Score</Th><Th>Open</Th><Th></Th></>}>
            {assets.slice(0, 8).map((a) => (
              <tr key={a.id}>
                <Td>
                  <div className="font-medium">{a.name}</div>
                  <div className="font-mono text-xs text-ink-subtle">{a.target}</div>
                </Td>
                <Td className={`font-semibold tabular-nums ${gradeClass(a.latest_grade)}`}>{a.latest_score ?? "—"}</Td>
                <Td>
                  {Object.entries(a.open_findings || {}).filter(([sev]) => sev !== "informational").map(([sev, n]) => (
                    <span key={sev} className="mr-2 inline-flex items-center gap-1 text-xs text-ink-muted">
                      <span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY_COLOR[sev as keyof typeof SEVERITY_COLOR] }} aria-hidden /> {n}
                    </span>
                  ))}
                  {Object.keys(a.open_findings || {}).length === 0 ? <span className="text-xs text-ink-subtle">—</span> : null}
                </Td>
                <Td className="text-right">
                  <ScanButton assetId={a.id} assetType={a.type} size="sm" variant="outline" />
                </Td>
              </tr>
            ))}
          </Table>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader title="Devices" />
          <CardBody className="space-y-2 text-sm">
            {devices.length === 0 ? (
              <>
                <p className="text-ink-muted">No devices paired yet.</p>
                <Link href="/devices" className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"><Laptop className="h-3.5 w-3.5" aria-hidden /> Pair a Windows device</Link>
              </>
            ) : (
              devices.map((d) => (
                <div key={d.id} className="flex items-center justify-between">
                  <div>
                    <div className="font-medium">{d.name}</div>
                    <div className="text-xs text-ink-subtle">{d.info.os_name || "Windows"}</div>
                  </div>
                  <Pill tone={d.status === "online" ? "success" : d.status === "offline" ? "warning" : "neutral"}>{d.status.replace("_", " ")}</Pill>
                </div>
              ))
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Latest reports" />
          <CardBody className="space-y-2 text-sm">
            {data.reports.length === 0 ? (
              <>
                <p className="text-ink-muted">No reports generated yet.</p>
                <Link href="/reports" className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"><ListChecks className="h-3.5 w-3.5" aria-hidden /> Create a report</Link>
              </>
            ) : (
              data.reports.map((r) => (
                <Link key={r.id} href="/reports" className="flex items-center justify-between rounded-md px-2 py-1 hover:bg-surface-2">
                  <span className="truncate">{r.title}</span>
                  <span className="text-xs text-ink-subtle">{formatDate(r.generated_at)}</span>
                </Link>
              ))
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="System status" />
          <CardBody className="space-y-2 text-sm">
            <Row label="AI assistant" value={data.ai.configured ? `${data.ai.provider} configured` : "Not configured"} ok={data.ai.configured && data.ai.reachable !== false} />
            <Row label="Pending remediation jobs" value={String(data.remediation.pending_jobs)} ok={data.remediation.pending_jobs === 0} />
            <Row label="Remediation actions available" value={String(data.remediation.actions_available)} ok />
            <Row label="Scoring policy" value="deterministic v1.0" ok />
            <div className="flex items-center gap-2 pt-1 text-xs text-ink-muted">
              <Bot className="h-3.5 w-3.5" aria-hidden /> AI explains findings; it never scores, invents findings or changes settings.
            </div>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}

function Row({ label, value, ok }: { label: string; value: string; ok: boolean }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-ink-muted">{label}</span>
      <span className="flex items-center gap-1.5">
        <span className={`h-1.5 w-1.5 rounded-full ${ok ? "bg-emerald-400" : "bg-amber-400"}`} aria-hidden />
        {value}
      </span>
    </div>
  );
}


