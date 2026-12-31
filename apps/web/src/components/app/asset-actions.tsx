"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import type { Asset } from "@/lib/types";
import { describeError, proxySend } from "@/lib/api-client";
import { formatDate, openFindingsTotal, relativeDate, SEVERITY_COLOR, SEVERITY_ORDER } from "@/lib/format";
import { Button, FieldError, Label, Pill, Textarea, useToast } from "@/components/ui";
import { ConfirmDialog, CopyButton, Disclosure } from "@/components/ui/extras";
import { ScanButton } from "@/components/app/scan-button";

type AssetActionProps = { asset: Asset };

/** Actions for one asset row: scan, verify ownership (websites), manage token (repos), delete. */
export function AssetActions({ asset }: AssetActionProps) {
  const router = useRouter();
  const isWebsite = asset.type === "website";
  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      {isWebsite ? (
        asset.verified ? (
          <ScanButton assetId={asset.id} assetType={asset.type} extended />
        ) : (
          <VerifyButton asset={asset} />
        )
      ) : (
        <TokenButton asset={asset} />
      )}
      <ScanButton assetId={asset.id} assetType={asset.type} />
      <ConfirmDialog
        title={`Delete ${asset.name}?`}
        description="The asset and its pairing settings are removed. Scans and findings are kept so your history stays auditable. This cannot be undone."
        confirmLabel="Delete asset"
        onConfirm={async () => {
          await proxySend<void>("DELETE", `/assets/${asset.id}`);
          router.refresh();
        }}
        trigger={<Button size="sm" variant="ghost" className="text-rose-300 hover:bg-rose-500/10 hover:text-rose-200" aria-label={`Delete ${asset.name}`}><Trash2 aria-hidden /></Button>}
      />
    </div>
  );
}

function VerifyButton({ asset }: AssetActionProps) {
  const router = useRouter();
  const { toast } = useToast();
  const [open, setOpen] = useState(false);
  const [record, setRecord] = useState<string | null>(asset.verification_record);
  const [token, setToken] = useState<string | null>(asset.verification_token);
  const [instructions, setInstructions] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  function openPanel() {
    setOpen(true);
    if (record || busy) return;
    setBusy(true);
    proxySend<{ record: string; token: string; instructions: string }>("POST", `/assets/${asset.id}/verify-domain`)
      .then((r) => {
        setRecord(r.record);
        setToken(r.token);
        setInstructions(r.instructions);
      })
      .catch((err) => setError(describeError(err)))
      .finally(() => setBusy(false));
  }

  async function check() {
    setChecking(true);
    try {
      const r = await proxySend<{ verified: boolean; hint?: string }>("POST", `/assets/${asset.id}/check-verification`);
      if (r.verified) {
        toast({ title: "Ownership verified", description: "Extended checks are now available for this website.", tone: "success" });
        setOpen(false);
        router.refresh();
      } else {
        toast({ title: "Record not found yet", description: r.hint || "DNS changes can take a few minutes to propagate. Try again shortly.", tone: "info" });
      }
    } catch (err) {
      toast({ title: "Verification failed", description: describeError(err), tone: "error" });
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="relative">
      <Button size="sm" variant="outline" onClick={() => (open ? setOpen(false) : openPanel())} aria-expanded={open} aria-haspopup="dialog">
        <KeyRound aria-hidden /> Verify ownership
      </Button>
      {open ? (
        <div role="dialog" aria-label="Verify domain ownership" className="absolute right-0 top-10 z-20 w-[420px] max-w-[90vw] space-y-3 rounded-panel border border-line bg-surface p-4 shadow-panel">
          {error ? <FieldError>{error}</FieldError> : null}
          {busy ? <p className="text-xs text-ink-muted">Creating a verification challenge…</p> : null}
          {record && token ? (
            <>
              <div>
                <div className="mb-1 text-xs font-semibold text-ink">1. Publish this DNS TXT record</div>
                <div className="mb-1 text-xs text-ink-muted">Name</div>
                <div className="mb-2 flex items-center justify-between gap-2 rounded-md border border-line bg-canvas/60 px-2.5 py-1.5 font-mono text-xs">
                  <span className="break-all">{record}</span>
                  <CopyButton text={record} label="Copy record name" />
                </div>
                <div className="mb-1 text-xs text-ink-muted">Value</div>
                <div className="flex items-center justify-between gap-2 rounded-md border border-line bg-canvas/60 px-2.5 py-1.5 font-mono text-xs">
                  <span className="break-all">{token}</span>
                  <CopyButton text={token} label="Copy record value" />
                </div>
              </div>
              <div className="text-xs text-ink-muted">2. Wait for the record to propagate, then check.</div>
              <div className="flex justify-end gap-2">
                <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>Close</Button>
                <Button size="sm" loading={checking} onClick={check}>Check now</Button>
              </div>
            </>
          ) : null}
          {instructions ? <Disclosure summary="How verification works"><p className="text-xs leading-5 text-ink-muted">{instructions}</p></Disclosure> : null}
        </div>
      ) : null}
    </div>
  );
}

function TokenButton({ asset }: AssetActionProps) {
  const { toast } = useToast();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const stored = typeof window === "undefined" ? false : Boolean(sessionStorage.getItem(`cg:token:${asset.id}`));
  const [hasToken, setHasToken] = useState(stored);

  function save() {
    setError(null);
    const trimmed = value.trim();
    if (trimmed && !/^(?:ghp_|github_pat_|gho_|ghu_)[A-Za-z0-9_]+$/.test(trimmed)) {
      setError("Use a GitHub token starting with ghp_ or github_pat_.");
      return;
    }
    try {
      if (trimmed) sessionStorage.setItem(`cg:token:${asset.id}`, trimmed);
      else sessionStorage.removeItem(`cg:token:${asset.id}`);
      setHasToken(Boolean(trimmed));
      setOpen(false);
      setValue("");
      toast({ title: trimmed ? "Token kept for this browser session" : "Token removed", description: "Tokens are held in this tab's session storage only and sent with each scan. They are never stored by the server.", tone: "info" });
    } catch {
      setError("Session storage is unavailable in this browser.");
    }
  }

  return (
    <div className="relative">
      <Button size="sm" variant={hasToken ? "secondary" : "outline"} onClick={() => setOpen((o) => !o)} aria-expanded={open} aria-haspopup="dialog">
        <KeyRound aria-hidden /> {hasToken ? "Token set" : "Private repo token"}
      </Button>
      {open ? (
        <div role="dialog" aria-label="GitHub token for private repositories" className="absolute right-0 top-10 z-20 w-[380px] max-w-[90vw] space-y-3 rounded-panel border border-line bg-surface p-4 shadow-panel">
          <div>
            <Label htmlFor={`token-${asset.id}`} hint="Read-only fine-grained token with Contents, Metadata and Actions access. Held in this tab only; never stored on the server.">
              GitHub token
            </Label>
            <Textarea id={`token-${asset.id}`} rows={2} value={value} onChange={(e) => setValue(e.target.value)} placeholder="github_pat_…" autoComplete="off" spellCheck={false} />
          </div>
          {error ? <FieldError>{error}</FieldError> : null}
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
            <Button size="sm" onClick={save}>{value.trim() ? "Save for this session" : "Remove token"}</Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

/** Severity chips for an asset's open findings. */
export function FindingChips({ asset }: AssetActionProps) {
  const entries = SEVERITY_ORDER.filter((sev) => (asset.open_findings?.[sev] ?? 0) > 0);
  if (entries.length === 0) return <span className="text-xs text-ink-subtle">—</span>;
  return (
    <span className="flex flex-wrap gap-1.5">
      {entries.map((sev) => (
        <span key={sev} className="inline-flex items-center gap-1 rounded-md bg-surface-3 px-1.5 py-0.5 text-xs text-ink">
          <span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY_COLOR[sev] }} aria-hidden />
          {asset.open_findings[sev]} <span className="text-ink-subtle">{sev === "informational" ? "info" : sev}</span>
        </span>
      ))}
    </span>
  );
}

export function AssetScore({ asset }: AssetActionProps) {
  if (asset.latest_score === null) return <span className="text-xs text-ink-subtle">Not scanned</span>;
  const color = asset.latest_score >= 90 ? "text-emerald-300" : asset.latest_score >= 75 ? "text-blue-300" : asset.latest_score >= 60 ? "text-amber-300" : "text-rose-300";
  return (
    <span className={`font-semibold tabular-nums ${color}`}>
      {asset.latest_score} <span className="text-xs font-normal text-ink-muted">/ 100</span>
    </span>
  );
}

export function AssetMeta({ asset }: AssetActionProps) {
  const total = openFindingsTotal(asset);
  return (
    <div className="text-xs text-ink-muted">
      <div>Added {relativeDate(asset.created_at)}</div>
      <div>Last scan {asset.last_scan_at ? relativeDate(asset.last_scan_at) : "never"}</div>
      <div className="mt-1">
        {total === 0 && asset.last_scan_id ? <Pill tone="success">No open findings</Pill> : total > 0 ? <Pill tone={Object.keys(asset.open_findings).some((s) => s === "critical" || s === "high") ? "danger" : "warning"}>{total} open</Pill> : null}
      </div>
      <div className="mt-1 text-[11px] text-ink-subtle">{formatDate(asset.last_scan_at || asset.created_at)}</div>
    </div>
  );
}
