"use client";

import { AlertTriangle, RefreshCw } from "lucide-react";

export function ApiUnavailable({ message }: { message?: string }) {
  return (
    <div className="mx-auto mt-16 max-w-lg rounded-panel border border-line bg-surface p-6 shadow-panel" role="alert">
      <div className="flex items-start gap-3">
        <div className="mt-0.5 rounded-lg bg-amber-500/15 p-2 text-amber-300">
          <AlertTriangle className="h-5 w-5" aria-hidden />
        </div>
        <div className="min-w-0">
          <h2 className="text-base font-semibold">The CyberGuardian API is not reachable</h2>
          <p className="mt-1 text-sm text-ink-muted">
            The web interface talks to the local API service. Start it in a terminal and reload this page:
          </p>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs text-ink">cyberguardian-api</pre>
          {message ? <p className="mt-3 text-xs text-ink-subtle">{message}</p> : null}
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-4 inline-flex items-center gap-2 rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white hover:bg-accent-strong"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Retry
          </button>
        </div>
      </div>
    </div>
  );
}
