import { api } from "@/lib/api";
import { formatUptime } from "@/lib/format";
import { Card, CardBody, CardHeader, PageHeader } from "@/components/ui";
import { AiSettingsForm, RemediationSettingsForm } from "@/components/app/settings-forms";

export const dynamic = "force-dynamic";

export const metadata = { title: "Settings" };

export default async function SettingsPage() {
  const [settings, status] = await Promise.all([api.settings(), api.status()]);
  const config = status.config as Record<string, unknown>;
  return (
    <div className="space-y-6">
      <PageHeader title="Settings" description="AI providers, remediation policy and server information. Secrets are stored encrypted on the server and never returned to the browser." />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="AI assistant" description="Provider-independent: a local Ollama model or any supported cloud API." />
          <CardBody><AiSettingsForm initial={settings.ai} /></CardBody>
        </Card>
        <div className="space-y-4">
          <Card>
            <CardHeader title="Remediation policy" description="Server-wide guardrails for the allow-listed Windows actions." />
            <CardBody><RemediationSettingsForm initial={settings.remediation} /></CardBody>
          </Card>
          <Card>
            <CardHeader title="Server" description="Read-only runtime information." />
            <CardBody>
              <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[180px_1fr]">
                <Row label="Version" value={status.version} />
                <Row label="Environment" value={String(config.environment ?? "—")} />
                <Row label="Storage backend" value={String(config.storage_backend ?? "—")} />
                <Row label="Data directory" value={<span className="font-mono text-xs">{String(config.data_dir ?? "—")}</span>} />
                <Row label="Checks available" value={String(status.checks_available)} />
                <Row label="Remediation actions" value={String(status.remediation_actions)} />
                <Row label="Scoring policy" value={status.scoring_version} />
                <Row label="Agent protocol" value={`v${status.agent_protocol_version}`} />
                <Row label="Demo mode" value={config.demo_mode ? "On" : "Off"} />
                <Row label="OSV vulnerability lookup" value={config.osv_enabled ? "Enabled" : "Disabled"} />
                <Row label="GitHub token (server-wide)" value={config.github_token_set ? "Set" : "Not set"} />
                <Row label="Uptime" value={formatUptime(status.uptime_seconds)} />
                <Row label="Background tasks" value={String(status.active_background_tasks)} />
              </dl>
              <p className="mt-4 text-xs text-ink-muted">
                Binding, ports, storage backend and environment are configured through environment variables or <code className="rounded bg-canvas/60 px-1 font-mono text-[11px]">.env</code>. See the deployment documentation for the full list.
              </p>
            </CardBody>
          </Card>
        </div>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <>
      <dt className="text-ink-muted">{label}</dt>
      <dd className="text-ink">{value}</dd>
    </>
  );
}
