import { ShieldCheck, Wrench } from "lucide-react";
import { api } from "@/lib/api";
import { RISK_CLASS } from "@/lib/format";
import { Card, CardBody, CardHeader, PageHeader, Pill } from "@/components/ui";
import { JobsTable, RemediationWizard } from "@/components/app/remediation-client";

export const dynamic = "force-dynamic";

export const metadata = { title: "Remediation" };

export default async function RemediationPage() {
  const [actions, jobs, devices, findings, settings] = await Promise.all([api.actions(), api.jobs(), api.devices(), api.findings({ status: "open", limit: 500 }), api.settings()]);
  const enabled = settings.remediation.enabled;
  const pending = jobs.filter((j) => ["awaiting_agent", "running", "verifying"].includes(j.status)).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Remediation"
        description="Only a fixed, reviewed allow-list of actions can ever run. Every job needs a server-side preview and your explicit approval; the AI assistant cannot create or trigger actions."
      />

      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Server policy" value={enabled ? "Enabled" : "Disabled"} hint={enabled ? `Maximum risk: ${settings.remediation.max_risk}` : "Enable it in Settings"} />
        <Stat label="Allow-listed actions" value={actions.length} hint="Fixed command sequences, never AI-generated" />
        <Stat label="Jobs in progress" value={pending} hint={`${jobs.length} total`} />
      </div>

      <Card>
        <CardHeader title="Run an approved action" description="Preview the exact setting changes first. Nothing is applied until you approve the preview." />
        <CardBody>
          <RemediationWizard actions={actions} devices={devices} findings={findings} enabled={enabled} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Job history" description="Each job records the state before and after, the agent output and the verification result." />
        <CardBody>
          <JobsTable jobs={jobs} actions={actions} devices={devices} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Allow-listed actions" description="These are the only automated actions CyberGuardian will ever perform. Anything else is denied by policy." />
        <div className="grid gap-px bg-line sm:grid-cols-2">
          {actions.map((a) => (
            <div key={a.id} className="bg-surface p-5">
              <div className="flex flex-wrap items-center gap-2">
                <Wrench className="h-4 w-4 text-accent" aria-hidden />
                <h3 className="text-sm font-semibold">{a.title}</h3>
                <span className={`rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${RISK_CLASS[a.risk]}`}>{a.risk} risk</span>
              </div>
              <p className="mt-1.5 text-xs leading-5 text-ink-muted">{a.description}</p>
              <dl className="mt-3 space-y-1 text-[11px] text-ink-muted">
                <div><dt className="inline font-medium text-ink">ID:</dt> <dd className="inline font-mono">{a.id}</dd></div>
                <div><dt className="inline font-medium text-ink">Category:</dt> <dd className="inline">{a.category}</dd></div>
                <div><dt className="inline font-medium text-ink">Verifies with:</dt> <dd className="inline font-mono">{a.verification_check_id}</dd></div>
              </dl>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {a.requires_admin ? <Pill tone="warning">Elevated agent</Pill> : null}
                {a.requires_reboot ? <Pill tone="warning">May need restart</Pill> : null}
                {a.rollback_available ? <Pill tone="success">Rollback available</Pill> : <Pill tone="neutral">No automatic rollback</Pill>}
              </div>
              {a.references.length ? (
                <ul className="mt-3 space-y-0.5">
                  {a.references.map((r) => <li key={r}><a href={r} target="_blank" rel="noopener noreferrer" className="break-all text-[11px] text-accent hover:underline">{r}</a></li>)}
                </ul>
              ) : null}
            </div>
          ))}
        </div>
      </Card>

      <p className="flex items-start gap-2 text-xs text-ink-muted">
        <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
        Rollback restores the settings captured before the job ran. A rollback is itself a job that is verified afterwards; it is only offered when a snapshot exists for a completed job.
      </p>
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <Card className="px-5 py-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-subtle">{label}</div>
      <div className="mt-1 text-[24px] font-semibold">{value}</div>
      {hint ? <div className="mt-1 text-xs text-ink-muted">{hint}</div> : null}
    </Card>
  );
}
