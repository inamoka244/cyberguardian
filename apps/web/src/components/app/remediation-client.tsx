"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { RotateCcw, ShieldCheck, Wrench } from "lucide-react";
import type { Device, Finding, RemediationActionInfo, RemediationJob, RemediationPreviewView } from "@/lib/types";
import { describeError, proxyGet, proxySend } from "@/lib/api-client";
import { RISK_CLASS } from "@/lib/format";
import { Button, Pill, useToast } from "@/components/ui";
import { Checkbox, Disclosure } from "@/components/ui/extras";

type Preview = RemediationPreviewView;

/** Three-step flow: choose action → review server-side preview → approve and queue the job. */
export function RemediationWizard({ actions, devices, findings, enabled }: { actions: RemediationActionInfo[]; devices: Device[]; findings: Finding[]; enabled: boolean }) {
  const router = useRouter();
  const { toast } = useToast();
  const eligible = devices.filter((d) => !d.revoked && d.remediation_enabled);
  const [deviceId, setDeviceId] = useState(eligible[0]?.id ?? "");
  const [actionId, setActionId] = useState("");
  const [findingId, setFindingId] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const action = actions.find((a) => a.id === actionId);
  const relatedFindings = findings.filter((f) => f.status === "open" && Boolean(action) && f.remediation_action_id === action!.id);

  function reset() {
    setPreview(null);
    setError(null);
    setReviewed(false);
  }

  async function requestPreview() {
    setBusy(true);
    setError(null);
    try {
      const p = await proxySend<Preview>("POST", "/remediation/preview", { action_id: actionId, device_id: deviceId, finding_id: findingId || null });
      setPreview(p);
      setReviewed(false);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function approve() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    try {
      const approval = await proxySend<{ approval_id: string }>("POST", "/remediation/approvals", {
        preview_hash: preview.preview_hash,
        action_id: preview.action_id,
        device_id: preview.device_id,
        finding_id: preview.finding_id,
        expires_at: preview.expires_at,
        confirm: true,
      });
      const job = await proxySend<RemediationJob>("POST", `/remediation/jobs?approval_id=${encodeURIComponent(approval.approval_id)}`);
      toast({ title: "Remediation queued", description: `Job ${job.id} waits for the device agent. Nothing runs until the agent picks it up.`, tone: "success" });
      reset();
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  if (!enabled) {
    return <p className="text-sm text-ink-muted">Remediation is disabled on this server. Enable it in Settings, then opt in per device.</p>;
  }
  if (eligible.length === 0) {
    return <p className="text-sm text-ink-muted">No device allows remediation yet. Pair a Windows device and enable remediation for it on the Devices page.</p>;
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-4 sm:grid-cols-3">
        <SelectField label="Device" value={deviceId} onChange={(v) => { setDeviceId(v); reset(); }}>
          {eligible.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.hostname})</option>)}
        </SelectField>
        <SelectField label="Action" value={actionId} onChange={(v) => { setActionId(v); setFindingId(""); reset(); }}>
          <option value="">Choose an allow-listed action…</option>
          {actions.map((a) => <option key={a.id} value={a.id}>{a.title}</option>)}
        </SelectField>
        <SelectField label="Related finding (optional)" value={findingId} onChange={(v) => { setFindingId(v); reset(); }}>
          <option value="">None</option>
          {relatedFindings.map((f) => <option key={f.id} value={f.id}>{f.title}</option>)}
        </SelectField>
      </div>

      {action ? (
        <div className="rounded-lg border border-line bg-canvas/40 p-4 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${RISK_CLASS[action.risk]}`}>{action.risk} risk</span>
            {action.requires_admin ? <Pill tone="warning">Needs an elevated agent</Pill> : null}
            {action.requires_reboot ? <Pill tone="warning">May require a restart</Pill> : null}
            {action.rollback_available ? <Pill tone="success">Rollback available</Pill> : <Pill tone="neutral">No rollback</Pill>}
          </div>
          <p className="mt-2 text-ink">{action.description}</p>
          <p className="mt-1 text-xs text-ink-muted"><span className="font-medium text-ink">What it does:</span> {action.execution_summary}</p>
          <p className="mt-1 text-xs text-ink-muted"><span className="font-medium text-ink">Expected impact:</span> {action.expected_impact}</p>
          {action.preconditions.length ? (
            <p className="mt-1 text-xs text-ink-muted"><span className="font-medium text-ink">Preconditions:</span> {action.preconditions.join(" · ")}</p>
          ) : null}
          <p className="mt-1 font-mono text-[11px] text-ink-subtle">Fixed, reviewed command sequence — never generated by AI. Verified by check <span className="text-ink">{action.verification_check_id}</span>.</p>
        </div>
      ) : null}

      {error ? <p role="alert" className="text-sm text-rose-300">{error}</p> : null}

      <div className="flex items-center gap-3">
        <Button onClick={requestPreview} loading={busy} disabled={!actionId || !deviceId}><Wrench aria-hidden /> Preview changes</Button>
        {preview ? <span className="text-xs text-ink-muted">Preview expires {new Date(preview.expires_at).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}</span> : null}
      </div>

      {preview ? <PreviewReview preview={preview} reviewed={reviewed} onReviewed={setReviewed} busy={busy} onApprove={approve} /> : null}
    </div>
  );
}

function SelectField({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1.5 text-sm">
      <span className="text-xs font-medium text-ink-muted">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="h-9 rounded-lg border border-line bg-canvas px-3 text-sm text-ink focus:border-accent focus:outline-none">
        {children}
      </select>
    </label>
  );
}

function PreviewReview({ preview, reviewed, onReviewed, busy, onApprove }: { preview: Preview; reviewed: boolean; onReviewed: (v: boolean) => void; busy: boolean; onApprove: () => void }) {
  const allowed = preview.decision.allowed;
  const deviceName = preview.device_id;
  return (
    <div className={`space-y-4 rounded-panel border p-4 ${allowed ? "border-line bg-surface" : "border-rose-500/40 bg-rose-500/5"}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{preview.action?.title || preview.action_id}</h3>
        <div className="flex items-center gap-2">
          <span className={`rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${RISK_CLASS[preview.risk]}`}>{preview.risk} risk</span>
          {allowed ? <Pill tone="success">Allowed by policy</Pill> : <Pill tone="danger">Denied by policy</Pill>}
        </div>
      </div>
      <p className="text-xs text-ink-muted">Target device <span className="font-mono text-ink">{deviceName}</span> · Policy {preview.decision.policy_version}</p>
      {!allowed ? (
        <ul className="list-disc space-y-1 pl-5 text-sm text-rose-200">
          {preview.decision.reasons.map((r) => <li key={r}>{r}</li>)}
        </ul>
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-xs">
              <thead className="bg-surface-2 text-left text-ink-muted">
                <tr>
                  <th className="px-3 py-2 font-medium">Setting</th>
                  <th className="px-3 py-2 font-medium">Path</th>
                  <th className="px-3 py-2 font-medium">Current</th>
                  <th className="px-3 py-2 font-medium">Proposed</th>
                </tr>
              </thead>
              <tbody>
                {preview.changes.length === 0 ? (
                  <tr><td colSpan={4} className="px-3 py-3 text-ink-muted">No setting changes. The action may already be in the desired state; the agent will verify.</td></tr>
                ) : preview.changes.map((c) => (
                  <tr key={`${c.path}:${c.setting}`} className="border-t border-line">
                    <td className="px-3 py-2 align-top font-medium text-ink">{c.setting}<div className="mt-0.5 font-normal text-ink-muted">{c.description}</div></td>
                    <td className="px-3 py-2 align-top font-mono text-[11px] text-ink-muted">{c.path}</td>
                    <td className="px-3 py-2 align-top font-mono text-[11px]">{c.current ?? "—"}</td>
                    <td className="px-3 py-2 align-top font-mono text-[11px] text-emerald-300">{c.proposed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul className="space-y-1 text-xs text-ink-muted">
            <li>{preview.requires_admin ? "Runs only if the device agent is elevated." : "Runs with a standard agent."}</li>
            <li>{preview.rollback_available ? "A snapshot of the current state is stored so the change can be reverted." : "This action cannot be reverted automatically."}</li>
            <li>{preview.requires_reboot ? "A restart may be required for the change to take effect." : "Takes effect without a restart."}</li>
            <li>Result is verified with check <span className="font-mono text-ink">{preview.verification_check_id}</span> after the agent applies it.</li>
          </ul>
          <Checkbox checked={reviewed} onChange={onReviewed} label="I reviewed these exact changes and approve applying them to this device." />
          <div className="flex justify-end">
            <Button variant="primary" loading={busy} disabled={!reviewed} onClick={onApprove}><ShieldCheck aria-hidden /> Approve and queue</Button>
          </div>
        </>
      )}
    </div>
  );
}

/** Job history with verification outcome and the two-step rollback. */
export function JobsTable({ jobs, actions, devices }: { jobs: RemediationJob[]; actions: RemediationActionInfo[]; devices: Device[] }) {
  if (jobs.length === 0) return <p className="text-sm text-ink-muted">No remediation jobs yet.</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="text-left text-xs text-ink-muted">
          <tr>
            <th className="px-3 py-2 font-medium">Job</th>
            <th className="px-3 py-2 font-medium">Status</th>
            <th className="px-3 py-2 font-medium">Device</th>
            <th className="px-3 py-2 font-medium">Created</th>
            <th className="px-3 py-2 font-medium">Verification</th>
            <th className="px-3 py-2 text-right font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id} className="border-t border-line align-top">
              <td className="px-3 py-2">
                <div className="font-medium text-ink">{actions.find((a) => a.id === j.action_id)?.title || j.action_id}</div>
                <div className="font-mono text-[11px] text-ink-subtle">{j.id}{j.is_rollback ? " · rollback" : ""}</div>
                {j.error ? <div className="mt-1 max-w-sm text-xs text-rose-300">{j.error}</div> : null}
                {j.output ? <pre className="mt-1 max-w-sm overflow-x-auto whitespace-pre-wrap text-[11px] text-ink-muted">{j.output}</pre> : null}
              </td>
              <td className="px-3 py-2"><JobStatusPill status={j.status} /></td>
              <td className="px-3 py-2 text-xs">{devices.find((d) => d.id === j.device_id)?.name || j.device_id}</td>
              <td className="px-3 py-2 text-xs text-ink-muted">{new Date(j.created_at).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" })}</td>
              <td className="px-3 py-2 text-xs">{j.verification_status ?? "—"}</td>
              <td className="px-3 py-2 text-right">{j.rollback_available && ["succeeded", "verification_failed"].includes(j.status) ? <RollbackButton job={j} /> : null}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function JobStatusPill({ status }: { status: string }) {
  const tone = status === "succeeded" ? "success" : status === "failed" || status === "rollback_failed" ? "danger" : status === "verification_failed" ? "warning" : status === "rolled_back" ? "neutral" : "info";
  return <Pill tone={tone}>{status.replace(/_/g, " ")}</Pill>;
}

function RollbackButton({ job }: { job: RemediationJob }) {
  const router = useRouter();
  const { toast } = useToast();
  const [data, setData] = useState<{ preview_hash: string; expires_at: string; restore: Record<string, unknown>; rollback_summary: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function prepare() {
    setError(null);
    try {
      setData(await proxyGet<typeof data>(`/remediation/jobs/${job.id}/rollback/preview`));
    } catch (err) {
      setError(describeError(err));
    }
  }

  async function confirm() {
    if (!data) return;
    setBusy(true);
    setError(null);
    try {
      await proxySend<RemediationJob>("POST", `/remediation/jobs/${job.id}/rollback`, {
        preview_hash: data.preview_hash,
        action_id: job.action_id,
        device_id: job.device_id,
        finding_id: null,
        expires_at: data.expires_at,
        confirm: true,
      });
      toast({ title: "Rollback queued", description: "The agent restores the saved state and verifies it.", tone: "info" });
      setData(null);
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col items-end gap-2">
      <Button size="sm" variant="outline" onClick={prepare}><RotateCcw aria-hidden /> Roll back</Button>
      {error ? <span className="text-[11px] text-rose-300">{error}</span> : null}
      {data ? (
        <div className="w-72 rounded-lg border border-line bg-surface-2 p-3 text-left text-xs" role="dialog" aria-label="Confirm rollback">
          <p className="text-ink">{data.rollback_summary || "The saved snapshot will be restored on the device and verified."}</p>
          <Disclosure summary="Settings that will be restored" className="mt-2 bg-canvas/40">
            <pre className="max-h-40 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-ink-muted">{JSON.stringify(data.restore, null, 2)}</pre>
          </Disclosure>
          <div className="mt-3 flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setData(null)}>Cancel</Button>
            <Button size="sm" loading={busy} onClick={confirm}><RotateCcw aria-hidden /> Queue rollback</Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
