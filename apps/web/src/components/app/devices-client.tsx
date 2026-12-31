"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import type { Device, Pairing } from "@/lib/types";
import { describeError, proxySend } from "@/lib/api-client";
import { Pill, Button, useToast } from "@/components/ui";
import { CodeBlock, ConfirmDialog, Switch } from "@/components/ui/extras";

/** Creates a one-time pairing challenge and shows the exact command to run on the Windows device. */
export function PairingDialog() {
  const router = useRouter();
  const [pairing, setPairing] = useState<(Pairing & { code: string; command: string }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const p = await proxySend<Pairing & { code: string; command: string }>("POST", "/pairings", { label: "" });
      setPairing(p);
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  if (!pairing) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-ink-muted">
          A pairing code is valid for a limited time and can be used once. Run the generated command on the Windows device with the CyberGuardian agent installed.
        </p>
        {error ? <p role="alert" className="text-sm text-rose-300">{error}</p> : null}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" type="button" onClick={() => setError(null)}>Cancel</Button>
          <Button loading={busy} onClick={create}>Generate pairing code</Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <ol className="list-decimal space-y-2 pl-5 text-sm text-ink-muted">
        <li>Install the agent on the Windows device: <code className="rounded bg-canvas/60 px-1 py-0.5 font-mono text-xs">pip install cyberguardian-agent</code></li>
        <li>Run this command in PowerShell on that device:</li>
      </ol>
      <CodeBlock code={pairing.command} label="Pairing command" />
      <div className="grid grid-cols-2 gap-3 text-xs">
        <div>
          <div className="text-ink-subtle">Pairing ID</div>
          <div className="font-mono text-ink">{pairing.id}</div>
        </div>
        <div>
          <div className="text-ink-subtle">Expires</div>
          <div className="text-ink">{new Date(pairing.expires_at).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}</div>
        </div>
      </div>
      <p className="text-xs text-ink-muted">
        The agent connects outbound only, collects read-only security settings and never changes anything unless you approve a remediation on this server.
      </p>
      <div className="flex justify-end">
        <Button variant="secondary" onClick={() => setPairing(null)}>Done</Button>
      </div>
    </div>
  );
}

export function PendingPairings({ pairings }: { pairings: Pairing[] }) {
  const router = useRouter();
  const { toast } = useToast();
  if (pairings.length === 0) return null;
  return (
    <div className="rounded-panel border border-line bg-surface">
      <div className="border-b border-line px-5 py-3 text-sm font-semibold">Waiting for devices</div>
      <ul className="divide-y divide-line">
        {pairings.map((p) => (
          <li key={p.id} className="flex items-center justify-between gap-3 px-5 py-3 text-sm">
            <div>
              <div className="font-mono text-xs text-ink-muted">{p.id}</div>
              <div className="text-xs text-ink-subtle">Expires {new Date(p.expires_at).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}</div>
            </div>
            <Button
              size="sm"
              variant="ghost"
              onClick={async () => {
                try {
                  await proxySend<void>("DELETE", `/pairings/${p.id}`);
                  toast({ title: "Pairing code revoked", tone: "info" });
                  router.refresh();
                } catch (err) {
                  toast({ title: "Could not revoke", description: describeError(err), tone: "error" });
                }
              }}
            >
              <Trash2 aria-hidden /> Revoke
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function DeviceActions({ device, remediationEnabled }: { device: Device; remediationEnabled: boolean }) {
  const router = useRouter();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);

  async function toggleRemediation(value: boolean) {
    setBusy(true);
    try {
      await proxySend<Device>("PATCH", `/devices/${device.id}`, { remediation_enabled: value });
      toast({ title: value ? "Remediation enabled for this device" : "Remediation disabled for this device", tone: "info" });
      router.refresh();
    } catch (err) {
      toast({ title: "Could not update device", description: describeError(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center justify-end gap-3">
      <label className="flex items-center gap-2 text-xs text-ink-muted">
        <Switch checked={device.remediation_enabled} onChange={toggleRemediation} disabled={busy || !remediationEnabled} label={`Allow remediation on ${device.name}`} />
        Remediation
        {!remediationEnabled ? <span className="text-ink-subtle">(disabled globally)</span> : null}
      </label>
      <ConfirmDialog
        title={`Revoke ${device.name}?`}
        description="The agent's credentials are invalidated immediately. The device stays in the list as revoked and cannot connect again unless re-paired."
        confirmLabel="Revoke device"
        onConfirm={async () => {
          await proxySend<void>("DELETE", `/devices/${device.id}`);
          router.refresh();
        }}
        trigger={<Button size="sm" variant="ghost" className="text-amber-300 hover:bg-amber-500/10 hover:text-amber-200"><KeyRound aria-hidden /> Revoke</Button>}
      />
      <ConfirmDialog
        title={`Forget ${device.name}?`}
        description="The device, its credentials and its asset entry are deleted permanently. Scans and findings are kept for audit purposes."
        confirmLabel="Forget device"
        onConfirm={async () => {
          await proxySend<void>("POST", `/devices/${device.id}/forget`);
          router.refresh();
        }}
        trigger={<Button size="sm" variant="ghost" className="text-rose-300 hover:bg-rose-500/10 hover:text-rose-200"><Trash2 aria-hidden /> Forget</Button>}
      />
    </div>
  );
}

export function DeviceStatusPill({ device }: { device: Device }) {
  if (device.revoked) return <Pill tone="neutral">Revoked</Pill>;
  const tone = device.status === "online" ? "success" : device.status === "offline" ? "warning" : "neutral";
  return <Pill tone={tone}>{device.status.replace("_", " ")}</Pill>;
}
