import Link from "next/link";
import { Globe, ShieldCheck } from "lucide-react";
import type { Asset } from "@/lib/types";
import { Card, EmptyState, Pill, Table, Td, Th } from "@/components/ui";
import { AssetActions, AssetScore, FindingChips } from "@/components/app/asset-actions";
import { AddAssetDialog } from "@/components/app/add-asset-dialog";

/** Server-rendered table of website or repository assets with client-side row actions. */
export function AssetTable({ assets, kind }: { assets: Asset[]; kind: "website" | "github_repository" }) {
  if (assets.length === 0) {
    return (
      <EmptyState
        icon={kind === "website" ? <Globe /> : <ShieldCheck />}
        title={kind === "website" ? "No websites yet" : "No repositories yet"}
        description={kind === "website" ? "Add a public website you own. CyberGuardian checks TLS, security headers, cookies, email authentication and more." : "Add a GitHub repository to audit dependencies, secrets, workflow security, branch protection and code patterns."}
        action={<AddAssetDialog kind={kind} />}
      />
    );
  }
  return (
    <Card>
      <Table
        head={
          <>
            <Th>{kind === "website" ? "Website" : "Repository"}</Th>
            <Th>{kind === "website" ? "Ownership" : "Access"}</Th>
            <Th>Score</Th>
            <Th>Open findings</Th>
            <Th>Last scan</Th>
            <Th className="text-right">Actions</Th>
          </>
        }
      >
        {assets.map((a) => (
          <tr key={a.id}>
            <Td>
              <Link href={`/findings?asset=${encodeURIComponent(a.id)}`} className="font-medium text-ink hover:text-accent">{a.name}</Link>
              <div className="font-mono text-xs text-ink-subtle">{a.target}</div>
              {a.demo ? <Pill tone="violet" className="mt-1">Demo</Pill> : null}
            </Td>
            <Td>
              {kind === "website" ? (
                a.verified ? <Pill tone="success">Verified owner</Pill> : <Pill tone="neutral">Unverified</Pill>
              ) : (
                <Pill tone="neutral">Public API</Pill>
              )}
            </Td>
            <Td><AssetScore asset={a} /></Td>
            <Td><FindingChips asset={a} /></Td>
            <Td className="text-xs text-ink-muted">
              {a.last_scan_id ? (
                <>
                  <Link href={`/scans/${a.last_scan_id}`} className="text-accent hover:underline">View latest scan</Link>
                  <div>{new Date(a.last_scan_at || a.created_at).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" })}</div>
                </>
              ) : (
                "Never scanned"
              )}
            </Td>
            <Td className="text-right"><AssetActions asset={a} /></Td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}
