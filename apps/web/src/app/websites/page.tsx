import { ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import { PageHeader } from "@/components/ui";
import { AssetTable } from "@/components/app/asset-table";
import { AddAssetDialog } from "@/components/app/add-asset-dialog";

export const dynamic = "force-dynamic";

export const metadata = { title: "Websites" };

export default async function WebsitesPage() {
  const assets = (await api.assets()).filter((a) => a.type === "website");
  const scanned = assets.filter((a) => a.latest_score !== null);
  const verified = assets.filter((a) => a.verified).length;
  return (
    <div className="space-y-6">
      <PageHeader
        title="Websites"
        description="External security checks for public websites you own or are authorized to assess. Scans are read-only and never attempt exploitation."
        actions={<AddAssetDialog kind="website" />}
      />
      <div className="grid gap-3 sm:grid-cols-3">
        <SummaryCard label="Websites monitored" value={assets.length} />
        <SummaryCard label="Ownership verified" value={verified} hint="Verified domains unlock extended checks" />
        <SummaryCard label="Average score" value={scanned.length ? Math.round(scanned.reduce((sum, a) => sum + (a.latest_score || 0), 0) / scanned.length) : "—"} hint={scanned.length ? `${scanned.length} scanned` : "Run a scan to see a score"} />
      </div>
      <AssetTable assets={assets} kind="website" />
      <p className="flex items-start gap-2 text-xs text-ink-muted">
        <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
        Local, private and link-local addresses are refused before any connection is made, DNS answers are revalidated on every hop and redirects are re-checked. Only scan infrastructure you own or have explicit permission to test.
      </p>
    </div>
  );
}

function SummaryCard({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="rounded-panel border border-line bg-surface px-5 py-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-subtle">{label}</div>
      <div className="mt-1 text-[24px] font-semibold tabular-nums">{value}</div>
      {hint ? <div className="mt-1 text-xs text-ink-muted">{hint}</div> : null}
    </div>
  );
}
