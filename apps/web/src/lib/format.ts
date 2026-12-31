import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Confidence, Finding, Scan, Severity } from "./types";
export type { Severity } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
};

/** Solid badge backgrounds (WCAG AA on the dark theme with white text). */
export const SEVERITY_CLASS: Record<Severity, string> = {
  critical: "bg-[#b42318] text-white ring-[#b42318]/40",
  high: "bg-[#c4320a] text-white ring-[#c4320a]/40",
  medium: "bg-[#b54708] text-white ring-[#b54708]/40",
  low: "bg-[#1d4ed8] text-white ring-[#1d4ed8]/40",
  informational: "bg-[#334155] text-slate-100 ring-[#334155]/40",
};

/** Soft tints for charts and accents on the navy background. */
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#3b82f6",
  informational: "#64748b",
};

export const RISK_CLASS: Record<string, string> = {
  low: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  high: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" };

export const SCAN_STATUS_CLASS: Record<string, string> = {
  queued: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
  running: "bg-blue-500/15 text-blue-300 ring-blue-500/30",
  waiting_for_agent: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  completed: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  failed: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  cancelled: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
};

export const SCAN_STATUS_LABEL: Record<string, string> = {
  queued: "Queued",
  running: "Running",
  waiting_for_agent: "Waiting for device",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

export const FINDING_STATUS_LABEL: Record<string, string> = {
  open: "Open",
  accepted_risk: "Accepted risk",
  in_progress: "In progress",
  resolved: "Resolved",
  false_positive: "False positive",
};

export const CHECK_STATUS_CLASS: Record<string, string> = {
  pass: "text-emerald-300",
  fail: "text-rose-300",
  warning: "text-amber-300",
  unknown: "text-slate-400",
  not_supported: "text-slate-500",
  error: "text-slate-400",
};

export const ASSET_TYPE_LABEL: Record<string, string> = {
  website: "Website",
  github_repository: "Repository",
  device: "Device",
};

export function gradeClass(grade: string | null | undefined): string {
  switch (grade) {
    case "A":
      return "text-emerald-300";
    case "B":
      return "text-blue-300";
    case "C":
      return "text-amber-300";
    default:
      return "text-rose-300";
  }
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" });
}

export function relativeDate(value: string | null | undefined): string {
  if (!value) return "never";
  const diff = Date.now() - new Date(value).getTime();
  const mins = Math.round(diff / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days} d ago`;
  return formatDate(value);
}

export function formatPercent(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : `${Math.round(value * 100)}%`;
}

export function openFindingsTotal(asset: { open_findings: Record<string, number> }): number {
  return Object.values(asset.open_findings || {}).reduce((a, b) => a + b, 0);
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

export function scansInProgress(scans: Scan[]): number {
  return scans.filter((s) => ["queued", "running", "waiting_for_agent"].includes(s.status)).length;
}

export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}

export const CHECK_STATUS_LABEL: Record<string, string> = {
  pass: "Passed",
  fail: "Failed",
  warning: "Warning",
  unknown: "Unknown",
  not_supported: "Not supported",
  error: "Error",
};

export const ASSET_PAGE: Record<string, string> = {
  website: "/websites",
  github_repository: "/repositories",
  device: "/devices",
};

export function truncate(value: string, max = 80): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
