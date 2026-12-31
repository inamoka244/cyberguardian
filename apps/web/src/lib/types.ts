// Shared TypeScript types for the CyberGuardian API (v1). Mirrors apps/api schemas.

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Confidence = "high" | "medium" | "low";
export type FindingStatus = "open" | "accepted_risk" | "in_progress" | "resolved" | "false_positive";
export type ScanState = "queued" | "running" | "waiting_for_agent" | "completed" | "failed" | "cancelled";
export type AssetKind = "website" | "github_repository" | "device";
export type ProviderKind = "ollama" | "openai_compatible" | "anthropic" | "none";

export interface Asset {
  id: string;
  type: AssetKind;
  name: string;
  target: string;
  created_at: string;
  last_scan_id: string | null;
  last_scan_at: string | null;
  latest_score: number | null;
  latest_grade: string | null;
  open_findings: Record<string, number>;
  verified: boolean;
  verification_record: string | null;
  verification_token: string | null;
  notes: string;
  demo: boolean;
}

export interface Scan {
  id: string;
  type: AssetKind;
  asset_id: string;
  target: string;
  status: ScanState;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  score: number | null;
  grade: string | null;
  coverage: number | null;
  status_counts: Record<string, number>;
  severity_counts: Record<string, number>;
  findings_total: number;
  checks_total: number;
  scoring_version: string | null;
  error: string | null;
  device_id: string | null;
  extended: boolean;
  demo: boolean;
}

export interface CheckResultView {
  check_id: string;
  status: string;
  severity: Severity | null;
  title?: string;
  observed?: string;
  message?: string;
  confidence?: Confidence;
  evidence?: Record<string, unknown>;
  remediation?: { summary: string; action_id: string | null } | null;
  references?: string[];
  error?: string | null;
}

export interface ScanDetail extends Scan {
  results: CheckResultView[];
  asset_name: string | null;
}

export interface ScanCompare {
  base_scan_id: string;
  head_scan_id: string;
  score_before: number | null;
  score_after: number | null;
  fixed: string[];
  introduced: string[];
  still_failing: string[];
  improved: boolean;
}

export interface Finding {
  id: string;
  asset_id: string;
  asset_label: string;
  asset_type: AssetKind;
  scanner: string;
  scan_id: string;
  check_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  evidence: Record<string, unknown>;
  observed: string;
  detected_at: string;
  remediation_available: boolean;
  remediation: string | null;
  manual_steps: string[];
  remediation_action_id: string | null;
  references: string[];
  status_note: string | null;
  demo: boolean;
}

export interface Device {
  id: string;
  name: string;
  hostname: string;
  info: { hostname: string; os_name?: string; os_version?: string; os_build?: string; is_admin?: boolean; domain_joined?: boolean };
  agent_version: string;
  paired_at: string;
  last_seen: string | null;
  is_admin: boolean;
  remediation_enabled: boolean;
  revoked: boolean;
  status: "online" | "offline" | "never_connected";
  latest_score: number | null;
  demo: boolean;
}

export interface Pairing {
  id: string;
  label: string;
  created_at: string;
  expires_at: string;
  consumed: boolean;
  code?: string | null;
  command?: string | null;
}

export interface RemediationActionInfo {
  id: string;
  title: string;
  description: string;
  category: string;
  risk: "low" | "medium" | "high";
  requires_admin: boolean;
  requires_reboot: boolean;
  rollback_available: boolean;
  expected_impact: string;
  execution_summary: string;
  preconditions: string[];
  verification_check_id: string;
  related_check_ids: string[];
  references: string[];
}

export interface RemediationPreviewView {
  action_id: string;
  device_id: string;
  finding_id: string | null;
  action: RemediationActionInfo | null;
  decision: { allowed: boolean; reasons: string[]; policy_version: string };
  changes: { setting: string; path: string; current: string | null; proposed: string; description: string }[];
  risk: "low" | "medium" | "high";
  requires_admin: boolean;
  rollback_available: boolean;
  verification_check_id: string;
  requires_reboot: boolean;
  current_state: Record<string, unknown>;
  preview_hash: string;
  expires_at: string;
  created_at: string;
}

export interface RemediationJob {
  id: string;
  approval_id: string;
  action_id: string;
  device_id: string;
  finding_id: string | null;
  status: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
  verification_status: string | null;
  output: string;
  error: string | null;
  rollback_available: boolean;
  rollback_job_id: string | null;
  is_rollback: boolean;
  risk: "low" | "medium" | "high";
}

export interface Dashboard {
  overall_score: number | null;
  grade: string | null;
  assets: { total: number; websites: number; repositories: number; devices: number; scanned: number };
  devices: { paired: number; online: number };
  recent_scans: { id: string; type: AssetKind; target: string; status: ScanState; score: number | null; grade: string | null; created_at: string; finished_at: string | null }[];
  open_findings: { total: number; by_severity: Record<string, number>; remediable: number };
  remediation: { pending_jobs: number; actions_available: number };
  ai: { configured: boolean; reachable: boolean | null; detail: string | null; provider: ProviderKind };
  reports: { id: string; title: string; generated_at: string }[];
  recommended_actions: { finding_id: string; check_id: string; title: string; severity: Severity; asset: string; asset_id: string; remediation_available: boolean; action_id: string | null; summary: string }[];
  demo: boolean;
}

export interface SystemStatus {
  version: string;
  uptime_seconds: number;
  storage: Record<string, unknown>;
  config: Record<string, unknown>;
  ai_reachable: boolean | null;
  checks_available: number;
  remediation_actions: number;
  scoring_version: string;
  active_background_tasks: number;
  agent_protocol_version: number;
}

export interface AiProviders {
  default_provider: ProviderKind;
  configured: boolean;
  providers: {
    ollama: { base_url: string; model: string; requires_key: boolean };
    openai_compatible: { base_url: string; model: string; api_key_set: boolean };
    anthropic: { model: string; api_key_set: boolean };
  };
}

export interface AiAnswer {
  answer: string;
  cited_finding_ids: string[];
  key_points: string[];
  disclaimers: string[];
  provider: ProviderKind;
  model: string;
  redactions: number;
  truncated: boolean;
  refused: boolean;
  conversation_id: string | null;
}

export interface Conversation {
  id: string;
  title: string;
  messages: { role: "system" | "user" | "assistant"; content: string }[];
  created_at: string;
  updated_at: string;
}

export interface ReportSummary {
  id: string;
  title: string;
  subtitle: string;
  scan_ids: string[];
  formats: string[];
  generated_at: string;
  ai_summary_included: boolean;
  size_bytes: number;
}

export interface Settings {
  ai: AiProviders;
  remediation: { enabled: boolean; max_risk: "low" | "medium" | "high"; allow_reboot_requiring: boolean };
  system: Record<string, unknown>;
}

export interface ApiError {
  detail: string;
  errors?: { field: string; message: string }[];
}
