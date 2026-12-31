"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { IN_PROGRESS_STATUSES, proxyGet } from "@/lib/api-client";

/** Re-fetches the page while any scan is still queued, running or waiting for a device. */
export function ProgressRefresher({ targets }: { targets: { id: string; status: string; path: string }[] }) {
  const router = useRouter();
  const active = targets.filter((t) => IN_PROGRESS_STATUSES.includes(t.status));
  useEffect(() => {
    if (active.length === 0) return;
    let stopped = false;
    let timer: number | undefined;
    async function tick() {
      if (stopped) return;
      try {
        const results = await Promise.all(active.map((t) => proxyGet<{ status: string }>(t.path).catch(() => null)));
        if (results.some((r) => r && !IN_PROGRESS_STATUSES.includes(r.status))) router.refresh();
        else timer = window.setTimeout(tick, 4000);
      } catch {
        timer = window.setTimeout(tick, 8000);
      }
    }
    timer = window.setTimeout(tick, 4000);
    return () => {
      stopped = true;
      if (timer) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active.map((t) => t.id).join(","), active.length]);
  if (active.length === 0) return null;
  return (
    <p className="text-xs text-ink-muted" role="status" aria-live="polite">
      <span className="mr-1.5 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-accent align-middle" aria-hidden />
      {active.length === 1 ? "1 scan in progress — this page refreshes automatically." : `${active.length} scans in progress — this page refreshes automatically.`}
    </p>
  );
}
