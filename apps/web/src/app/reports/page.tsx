import { FileText } from "lucide-react";
import { api } from "@/lib/api";
import { Card, CardBody, CardHeader, EmptyState, PageHeader } from "@/components/ui";
import { CreateReportForm, ReportRow } from "@/components/app/reports-client";

export const dynamic = "force-dynamic";

export const metadata = { title: "Reports" };

export default async function ReportsPage() {
  const [reports, scans, providers] = await Promise.all([api.reports(), api.scans({ limit: 100 }), api.aiProviders()]);
  return (
    <div className="space-y-6">
      <PageHeader title="Reports" description="Shareable documents built from completed scans: scores, findings with evidence and remediation guidance in Markdown, HTML or JSON." />
      <div className="grid gap-4 lg:grid-cols-[380px_1fr]">
        <Card>
          <CardHeader title="Generate a report" description="Reports are rendered on this server from stored evidence." />
          <CardBody><CreateReportForm scans={scans} aiConfigured={providers.configured} /></CardBody>
        </Card>
        <Card>
          <CardHeader title="Generated reports" description="Download links stay valid as long as the report exists." />
          {reports.length === 0 ? (
            <EmptyState icon={<FileText />} title="No reports yet" description="Pick one or more completed scans on the left to generate your first report." />
          ) : (
            <ul className="divide-y divide-line">{reports.map((r) => <ReportRow key={r.id} report={r} />)}</ul>
          )}
        </Card>
      </div>
    </div>
  );
}
