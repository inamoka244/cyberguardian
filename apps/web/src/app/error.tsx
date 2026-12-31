"use client";

import { ApiUnavailable } from "@/components/app/api-unavailable";

export default function ErrorPage({ error, reset }: { error: Error & { digest?: string; status?: number }; reset: () => void }) {
  const status = (error as { status?: number }).status;
  if (status === 502 || /not reachable|fetch failed|ECONNREFUSED/i.test(error.message)) {
    return <ApiUnavailable message={error.message} />;
  }
  return (
    <div className="mx-auto mt-16 max-w-lg rounded-panel border border-line bg-surface p-6 shadow-panel" role="alert">
      <h2 className="text-base font-semibold">Something went wrong</h2>
      <p className="mt-1 text-sm text-ink-muted">{error.message || "An unexpected error occurred while loading this page."}</p>
      <button type="button" onClick={reset} className="mt-4 rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white hover:bg-accent-strong">
        Try again
      </button>
    </div>
  );
}
