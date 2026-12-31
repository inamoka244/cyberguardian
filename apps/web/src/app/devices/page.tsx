import { Laptop, Plus } from "lucide-react";
import { api } from "@/lib/api";
import { formatUptime, relativeDate } from "@/lib/format";
import type { Device } from "@/lib/types";
import { Button, Card, CardHeader, Dialog, DialogContent, DialogTrigger, EmptyState, PageHeader, Table, Td, Th } from "@/components/ui";
import { DeviceActions, DeviceStatusPill, PairingDialog, PendingPairings } from "@/components/app/devices-client";
import { ScanButton } from "@/components/app/scan-button";

export const dynamic = "force-dynamic";

export const metadata = { title: "Devices" };

export default async function DevicesPage() {
  const [devices, pairings, status, assets] = await Promise.all([api.devices(), api.pairings(), api.status(), api.assets()]);
  const assetByDevice = new Map(assets.filter((a) => a.type === "device").map((a) => [a.target, a.id]));
  // Evaluated per request: this page is force-dynamic, so render time is request time.
  // eslint-disable-next-line react-hooks/purity
  const now = Date.now();
  const pending = pairings.filter((p) => !p.consumed && new Date(p.expires_at).getTime() > now);
  const online = devices.filter((d) => d.status === "online" && !d.revoked).length;
  const remediationEnabled = Boolean((status.config as { remediation_enabled?: boolean })?.remediation_enabled ?? true);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Devices"
        description="Windows devices paired through the local agent. The agent is read-only by default and communicates outbound only; nothing is changed without an approved remediation."
        actions={
          <Dialog>
            <DialogTrigger asChild>
              <Button><Plus aria-hidden /> Pair a device</Button>
            </DialogTrigger>
            <DialogContent title="Pair a Windows device" description="Generates a single-use code. The agent must be installed on the device first.">
              <PairingDialog />
            </DialogContent>
          </Dialog>
        }
      />

      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Paired devices" value={devices.filter((d) => !d.revoked).length} hint={`${online} online now`} />
        <Stat label="Average score" value={average(devices)} hint="Latest audit per device" />
        <Stat label="Server uptime" value={formatUptime(status.uptime_seconds)} hint={`Agent protocol v${status.agent_protocol_version}`} />
      </div>

      <PendingPairings pairings={pending} />

      {devices.length === 0 ? (
        <EmptyState
          icon={<Laptop />}
          title="No devices paired"
          description="Pair a Windows device to audit Defender, firewall, BitLocker, UAC, Secure Boot, RDP, update status and more. Scans are read-only."
          action={
            <Dialog>
              <DialogTrigger asChild><Button>Pair a device</Button></DialogTrigger>
              <DialogContent title="Pair a Windows device" description="Generates a single-use code. The agent must be installed on the device first.">
                <PairingDialog />
              </DialogContent>
            </Dialog>
          }
        />
      ) : (
        <Card>
          <CardHeader title="Paired devices" description="Remediation is opt-in per device and still requires an approved preview for every job." />
          <Table head={<><Th>Device</Th><Th>Status</Th><Th>Agent</Th><Th>Last seen</Th><Th>Score</Th><Th className="text-right">Actions</Th></>}>
            {devices.map((d) => (
              <tr key={d.id}>
                <Td>
                  <div className="font-medium">{d.name}{d.demo ? <span className="ml-2 text-[11px] text-violet-300">demo</span> : null}</div>
                  <div className="font-mono text-xs text-ink-subtle">{d.hostname}</div>
                  <div className="text-xs text-ink-muted">{[d.info.os_name, d.info.os_version, d.info.os_build].filter(Boolean).join(" · ")}</div>
                </Td>
                <Td><DeviceStatusPill device={d} /></Td>
                <Td className="text-xs text-ink-muted">
                  <div>v{d.agent_version}</div>
                  <div>{d.is_admin ? "Elevated agent" : "Standard user agent"}</div>
                </Td>
                <Td className="text-xs text-ink-muted">{d.last_seen ? relativeDate(d.last_seen) : "Never connected"}</Td>
                <Td>{d.latest_score === null ? <span className="text-xs text-ink-subtle">Not audited</span> : <span className="font-semibold tabular-nums">{d.latest_score}</span>}</Td>
                <Td className="text-right">
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    {assetByDevice.get(d.id) ? <ScanButton assetId={assetByDevice.get(d.id)!} assetType="device" /> : null}
                    <DeviceActions device={d} remediationEnabled={remediationEnabled} />
                  </div>
                </Td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
    </div>
  );
}

function average(devices: Device[]): string {
  const scored = devices.filter((d) => d.latest_score !== null);
  return scored.length ? String(Math.round(scored.reduce((s, d) => s + (d.latest_score || 0), 0) / scored.length)) : "—";
}

function Stat({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <Card className="px-5 py-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-subtle">{label}</div>
      <div className="mt-1 text-[24px] font-semibold tabular-nums">{value}</div>
      {hint ? <div className="mt-1 text-xs text-ink-muted">{hint}</div> : null}
    </Card>
  );
}
