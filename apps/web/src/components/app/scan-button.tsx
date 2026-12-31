"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Play } from "lucide-react";
import { Button, useToast, type ButtonProps } from "@/components/ui";
import { describeError, proxySend } from "@/lib/api-client";

/** Session-only storage for a per-scan GitHub token; never persisted server-side. */
export function sessionToken(assetId: string): string | null {
  try {
    return sessionStorage.getItem(`cg:token:${assetId}`);
  } catch {
    return null;
  }
}

/** Starts a scan through the same-origin proxy and refreshes server data. */
export function ScanButton({ assetId, assetType, extended = false, size = "sm", variant = "outline", label }: {
  assetId: string;
  assetType: string;
  extended?: boolean;
  size?: ButtonProps["size"];
  variant?: ButtonProps["variant"];
  label?: string;
}) {
  const router = useRouter();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const isDevice = assetType === "device";

  async function run() {
    setBusy(true);
    try {
      const token = assetType === "github_repository" ? sessionToken(assetId) : null;
      await proxySend<{ id: string }>("POST", "/scans", { asset_id: assetId, extended, token });
      toast({
        title: isDevice ? "Scan queued" : extended ? "Extended scan started" : "Scan started",
        description: isDevice ? "Waiting for the device agent to pick it up." : "Results appear on the Scans page when finished.",
        tone: "info",
      });
      router.refresh();
    } catch (err) {
      toast({ title: "Could not start scan", description: describeError(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Button size={size} variant={variant} loading={busy} onClick={run} aria-label={label || (extended ? "Run extended scan" : "Start scan")}>
      {!busy ? <Play aria-hidden /> : null}
      {label || (extended ? "Extended scan" : "Scan")}
    </Button>
  );
}
