// Server-side API client. The bearer token never reaches the browser: every call runs on the
// Next.js server (Server Components / Route Handlers) and reads its credentials from the
// environment or the token file shared with the API process.

import "server-only";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type {
  AiAnswer,
  AiProviders,
  Asset,
  Conversation,
  Dashboard,
  Device,
  Finding,
  Pairing,
  RemediationActionInfo,
  RemediationJob,
  RemediationPreviewView,
  ReportSummary,
  Scan,
  ScanCompare,
  ScanDetail,
  Settings,
  SystemStatus,
} from "./types";

export class ApiRequestError extends Error {
  constructor(
    public status: number,
    public detail: string,
    public errors?: { field: string; message: string }[],
  ) {
    super(detail);
  }
}

function resolveToken(): string {
  const env = process.env.CYBERGUARDIAN_API_TOKEN;
  if (env && env.trim()) return env.trim();
  const dataDir = process.env.CYBERGUARDIAN_DATA_DIR || "./data";
  const file = join(dataDir, "api_token");
  if (existsSync(file)) return readFileSync(file, "utf8").trim();
  throw new Error(
    "CyberGuardian API token not found. Set CYBERGUARDIAN_API_TOKEN or CYBERGUARDIAN_DATA_DIR so the web app can read <data_dir>/api_token.",
  );
}

export const API_BASE = (process.env.CYBERGUARDIAN_API_URL || "http://127.0.0.1:8787").replace(/\/$/, "");

export async function apiGet<T>(path: string, { revalidate = 0 }: { revalidate?: number } = {}): Promise<T> {
  const res = await fetch(`${API_BASE}/api/v1${path}`, {
    headers: { Authorization: `Bearer ${resolveToken()}` },
    cache: revalidate > 0 ? undefined : "no-store",
    next: revalidate > 0 ? { revalidate } : undefined,
  });
  if (!res.ok) throw await toError(res);
  return (await res.json()) as T;
}

export async function apiSend<T>(method: "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${API_BASE}/api/v1${path}`, {
    method,
    headers: { Authorization: `Bearer ${resolveToken()}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  if (!res.ok) throw await toError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

async function toError(res: Response): Promise<ApiRequestError> {
  let detail = `Request failed with HTTP ${res.status}`;
  let errors: { field: string; message: string }[] | undefined;
  try {
    const data = (await res.json()) as { detail?: string; errors?: { field: string; message: string }[] };
    if (data?.detail) detail = data.detail;
    errors = data?.errors;
  } catch {
    // non-JSON error body: keep the generic message
  }
  return new ApiRequestError(res.status, detail, errors);
}

export const api = {
  dashboard: () => apiGet<Dashboard>("/dashboard"),
  status: () => apiGet<SystemStatus>("/system/status"),
  assets: () => apiGet<Asset[]>("/assets"),
  asset: (id: string) => apiGet<Asset>(`/assets/${id}`),
  createAsset: (body: { type: "website" | "github_repository"; name: string; target: string }) => apiSend<Asset>("POST", "/assets", body),
  deleteAsset: (id: string) => apiSend<void>("DELETE", `/assets/${id}`),
  startVerification: (id: string) => apiSend<{ record: string; token: string; instructions: string }>("POST", `/assets/${id}/verify-domain`),
  checkVerification: (id: string) => apiSend<{ verified: boolean; record: string; hint?: string }>("POST", `/assets/${id}/check-verification`),
  scans: (params?: { asset_id?: string; scan_type?: string; limit?: number }) => apiGet<Scan[]>(`/scans?${new URLSearchParams(cleanParams(params))}`),
  scan: (id: string) => apiGet<ScanDetail>(`/scans/${id}`),
  startScan: (asset_id: string, extended = false, token?: string | null) => apiSend<Scan>("POST", "/scans", { asset_id, extended, token }),
  compare: (scanId: string, baseId: string) => apiGet<ScanCompare>(`/scans/${scanId}/compare/${baseId}`),
  deleteScan: (id: string) => apiSend<void>("DELETE", `/scans/${id}`),
  findings: (params?: { asset_id?: string; severity?: string; status?: string; scanner?: string; limit?: number }) => apiGet<Finding[]>(`/findings?${new URLSearchParams(cleanParams(params))}`),
  finding: (id: string) => apiGet<Finding>(`/findings/${id}`),
  updateFinding: (id: string, body: { status: string; note?: string }) => apiSend<Finding>("PATCH", `/findings/${id}`, body),
  devices: () => apiGet<Device[]>("/devices"),
  device: (id: string) => apiGet<Device>(`/devices/${id}`),
  updateDevice: (id: string, body: { name?: string; remediation_enabled?: boolean }) => apiSend<Device>("PATCH", `/devices/${id}`, body),
  revokeDevice: (id: string) => apiSend<void>("DELETE", `/devices/${id}`),
  forgetDevice: (id: string) => apiSend<void>("POST", `/devices/${id}/forget`),
  pairings: () => apiGet<Pairing[]>("/pairings"),
  createPairing: (label = "") => apiSend<Pairing>("POST", "/pairings", { label }),
  deletePairing: (id: string) => apiSend<void>("DELETE", `/pairings/${id}`),
  actions: () => apiGet<RemediationActionInfo[]>("/remediation/actions"),
  preview: (body: { action_id: string; device_id: string; finding_id: string | null }) => apiSend<RemediationPreviewView>("POST", "/remediation/preview", body),
  approve: (body: { preview_hash: string; action_id: string; device_id: string; finding_id: string | null; expires_at: string; confirm: true }) =>
    apiSend<{ approval_id: string; expires_at: string; preview_hash: string }>("POST", "/remediation/approvals", body),
  createJob: (approval_id: string) => apiSend<RemediationJob>("POST", `/remediation/jobs?approval_id=${encodeURIComponent(approval_id)}`),
  jobs: () => apiGet<RemediationJob[]>("/remediation/jobs"),
  job: (id: string) => apiGet<RemediationJob>(`/remediation/jobs/${id}`),
  rollbackPreview: (jobId: string) => apiGet<{ preview_hash: string; expires_at: string; restore: Record<string, unknown>; rollback_summary: string | null }>(`/remediation/jobs/${jobId}/rollback/preview`),
  rollback: (jobId: string, body: { preview_hash: string; action_id: string; device_id: string; finding_id: null; expires_at: string; confirm: true }) =>
    apiSend<RemediationJob>("POST", `/remediation/jobs/${jobId}/rollback`, body),
  aiProviders: () => apiGet<AiProviders>("/ai/providers"),
  aiTest: (provider: "ollama" | "openai_compatible" | "anthropic") => apiSend<{ ok: boolean; detail: string; latency_ms: number | null }>("POST", "/ai/test", { provider }),
  conversations: () => apiGet<Conversation[]>("/ai/conversations"),
  conversation: (id: string) => apiGet<Conversation>(`/ai/conversations/${id}`),
  chat: (body: { question: string; conversation_id?: string | null; scan_id?: string | null; finding_ids?: string[]; asset_id?: string | null }) => apiSend<AiAnswer>("POST", "/ai/chat", body),
  reports: () => apiGet<ReportSummary[]>("/reports"),
  createReport: (body: { title: string; subtitle: string; scan_ids: string[]; formats: string[]; include_ai_summary: boolean }) => apiSend<ReportSummary>("POST", "/reports", body),
  deleteReport: (id: string) => apiSend<void>("DELETE", `/reports/${id}`),
  settings: () => apiGet<Settings>("/settings"),
  updateAiSettings: (body: Record<string, unknown>) => apiSend<AiProviders>("PUT", "/settings/ai", body),
  updateRemediationSettings: (body: { enabled: boolean; max_risk: "low" | "medium" | "high"; allow_reboot_requiring: boolean }) =>
    apiSend<{ enabled: boolean; max_risk: string }>("PUT", "/settings/remediation", body),
};

function cleanParams(params?: Record<string, string | number | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(params || {})) if (v !== undefined && v !== "") out[k] = String(v);
  return out;
}

export type ApiClient = typeof api;
