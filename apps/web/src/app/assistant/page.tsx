import { api } from "@/lib/api";
import { PageHeader } from "@/components/ui";
import { AssistantWorkspace } from "@/components/app/assistant";

export const dynamic = "force-dynamic";

export const metadata = { title: "AI Assistant" };

export default async function AssistantPage() {
  const [conversations, scans, providers] = await Promise.all([api.conversations(), api.scans({ limit: 50 }), api.aiProviders()]);
  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Assistant"
        description="Explains findings, summarizes scans and suggests priorities using only your stored evidence. It never invents findings, never changes scores and cannot trigger remediation."
      />
      <AssistantWorkspace initialConversations={conversations} scans={scans.filter((s) => s.status === "completed")} configured={providers.configured} provider={providers.default_provider} />
      <p className="text-xs text-ink-subtle">
        Content from scanned sites and repositories is treated as untrusted and isolated from the model&apos;s instructions. Secrets are redacted before a request leaves this server. AI output is explanatory only; verify important decisions against the underlying evidence.
      </p>
    </div>
  );
}
