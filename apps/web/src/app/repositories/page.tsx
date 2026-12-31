import { GitBranch } from "lucide-react";
import { api } from "@/lib/api";
import { PageHeader } from "@/components/ui";
import { AssetTable } from "@/components/app/asset-table";
import { AddAssetDialog } from "@/components/app/add-asset-dialog";

export const dynamic = "force-dynamic";

export const metadata = { title: "Repositories" };

export default async function RepositoriesPage() {
  const assets = (await api.assets()).filter((a) => a.type === "github_repository");
  const scanned = assets.filter((a) => a.latest_score !== null);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Repositories"
        description="Security audits of GitHub repositories: vulnerable dependencies, exposed secrets, unsafe workflows, branch protection and risky code patterns."
        actions={<AddAssetDialog kind="github_repository" />}
      />
      <div className="grid gap-3 sm:grid-cols-3">
        <Summary label="Repositories" value={assets.length} />
        <Summary label="Scanned" value={scanned.length} hint="Audits use the GitHub REST API and OSV.dev" />
        <Summary label="Average score" value={scanned.length ? Math.round(scanned.reduce((sum, a) => sum + (a.latest_score || 0), 0) / scanned.length) : "—"} hint={scanned.length ? "Deterministic scoring" : "Run an audit to see a score"} />
      </div>
      <AssetTable assets={assets} kind="github_repository" />
      <p className="flex items-start gap-2 text-xs text-ink-muted">
        <GitBranch className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
        Audits request read-only access. File contents are analysed in memory for secrets and only redacted previews are kept. Raw source files are never sent to the AI provider.
      </p>
    </div>
  );
}

function Summary({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="rounded-panel border border-line bg-surface px-5 py-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-subtle">{label}</div>
      <div className="mt-1 text-[24px] font-semibold tabular-nums">{value}</div>
      {hint ? <div className="mt-1 text-xs text-ink-muted">{hint}</div> : null}
    </div>
  );
}
