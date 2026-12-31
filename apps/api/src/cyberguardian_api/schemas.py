"""Request/response contracts for the public API (v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberguardian.contracts.enums import AIProviderKind, RiskLevel


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ------------------------------------------------------------------ assets


class WebsiteAssetCreate(StrictModel):
    type: Literal["website"] = "website"
    name: str = Field(min_length=1, max_length=120)
    target: str = Field(min_length=3, max_length=253, description="Hostname such as example.com")

    @field_validator("name", "target")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v or any(ord(c) < 0x20 for c in v):
            msg = "must not be empty or contain control characters"
            raise ValueError(msg)
        return v


class GithubAssetCreate(StrictModel):
    type: Literal["github_repository"] = "github_repository"
    name: str = Field(min_length=1, max_length=120)
    target: str = Field(
        min_length=3,
        max_length=200,
        description="owner/repository or https://github.com/owner/repository",
    )
    token: str | None = Field(
        default=None,
        max_length=512,
        description="Optional fine-grained PAT used for this asset's scans only (never stored).",
    )


class AssetOut(StrictModel):
    id: str
    type: str
    name: str
    target: str
    created_at: datetime
    last_scan_id: str | None = None
    last_scan_at: datetime | None = None
    latest_score: int | None = None
    latest_grade: str | None = None
    open_findings: dict[str, int]
    verified: bool = False
    verification_record: str | None = Field(
        default=None, description="DNS TXT record name to publish for ownership verification."
    )
    verification_token: str | None = Field(default=None, description="Value to publish (shown only until verified).")
    notes: str = ""
    demo: bool = False


class DomainVerificationOut(StrictModel):
    record: str
    token: str
    verified: bool
    instructions: str


# ------------------------------------------------------------------- scans


class ScanCreate(StrictModel):
    asset_id: str = Field(min_length=1, max_length=128)
    extended: bool = Field(default=False, description="Run owner-verified extended checks (website assets).")
    token: str | None = Field(default=None, max_length=512, description="Per-scan GitHub token (never stored).")


class ScanOut(StrictModel):
    id: str
    type: str
    asset_id: str
    target: str
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    score: int | None
    grade: str | None
    coverage: float | None
    status_counts: dict[str, int]
    severity_counts: dict[str, int]
    findings_total: int
    checks_total: int
    scoring_version: str | None
    error: str | None
    device_id: str | None
    extended: bool
    demo: bool


class ScanDetail(ScanOut):
    results: list[dict[str, Any]] = Field(default_factory=list, description="One entry per check with evidence.")
    asset_name: str | None = None


class ScanCompareOut(StrictModel):
    base_scan_id: str
    head_scan_id: str
    score_before: int | None
    score_after: int | None
    fixed: list[str]
    introduced: list[str]
    still_failing: list[str]
    improved: bool


# ---------------------------------------------------------------- findings


class FindingOut(StrictModel):
    id: str
    asset_id: str
    asset_label: str
    asset_type: str
    scanner: str
    scan_id: str
    check_id: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    evidence: dict[str, Any]
    observed: str
    detected_at: datetime
    remediation_available: bool
    remediation: str | None
    manual_steps: list[str]
    remediation_action_id: str | None
    references: list[str]
    status_note: str | None
    demo: bool


class FindingUpdate(StrictModel):
    status: Literal["open", "accepted_risk", "in_progress", "resolved", "false_positive"]
    note: str | None = Field(default=None, max_length=2000)


# ----------------------------------------------------------- devices/pairing


class PairingCreate(StrictModel):
    label: str = Field(default="", max_length=120)


class PairingOut(StrictModel):
    id: str
    label: str
    created_at: datetime
    expires_at: datetime
    consumed: bool
    code: str | None = Field(default=None, description="Pairing code; only returned when the challenge is created.")
    command: str | None = Field(default=None, description="Ready-to-run pairing command for the Windows agent.")


class DeviceOut(StrictModel):
    id: str
    name: str
    hostname: str
    info: dict[str, Any]
    agent_version: str
    paired_at: datetime
    last_seen: datetime | None
    is_admin: bool
    remediation_enabled: bool
    revoked: bool
    status: str
    latest_score: int | None = None
    demo: bool = False


class DeviceUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=253)
    remediation_enabled: bool | None = None


# -------------------------------------------------------------- remediation


class RemediationActionOut(StrictModel):
    id: str
    title: str
    description: str
    category: str
    risk: str
    requires_admin: bool
    requires_reboot: bool
    rollback_available: bool
    expected_impact: str
    execution_summary: str
    preconditions: list[str]
    verification_check_id: str
    related_check_ids: list[str]
    references: list[str]


class RemediationPreviewRequest(StrictModel):
    action_id: str = Field(min_length=1, max_length=128)
    device_id: str = Field(min_length=1, max_length=128)
    finding_id: str | None = Field(default=None, max_length=128)


class RemediationApproveRequest(StrictModel):
    preview_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    action_id: str
    device_id: str
    finding_id: str | None = None
    expires_at: datetime
    confirm: Literal[True] = Field(description="Must be true: explicit approval of the previewed changes.")


class RemediationJobOut(StrictModel):
    id: str
    approval_id: str
    action_id: str
    device_id: str
    finding_id: str | None
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    before: dict[str, Any]
    after: dict[str, Any]
    verification_status: str | None
    output: str
    error: str | None
    rollback_available: bool
    rollback_job_id: str | None
    is_rollback: bool
    risk: str


# ----------------------------------------------------------------------- AI


class ChatRequest(StrictModel):
    question: str = Field(min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=128)
    scan_id: str | None = Field(default=None, max_length=128)
    finding_ids: list[str] = Field(default_factory=list, max_length=50)
    asset_id: str | None = Field(default=None, max_length=128)


class SummarizeRequest(StrictModel):
    scan_id: str = Field(min_length=1, max_length=128)


class ProviderTestRequest(StrictModel):
    provider: Literal["ollama", "openai_compatible", "anthropic"]


# ------------------------------------------------------------------ reports


class ReportCreate(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    subtitle: str = Field(default="", max_length=500)
    scan_ids: list[str] = Field(min_length=1, max_length=20)
    formats: list[Literal["markdown", "html", "json"]] = Field(min_length=1, max_length=3)
    include_ai_summary: bool = Field(
        default=False,
        description="Use the configured AI provider to write an executive summary (data leaves the machine).",
    )


# ------------------------------------------------------------------ system


class AISettingsUpdate(StrictModel):
    default_provider: AIProviderKind
    ollama_base_url: str | None = Field(default=None, max_length=500)
    ollama_model: str | None = Field(default=None, max_length=200)
    openai_base_url: str | None = Field(default=None, max_length=500)
    openai_api_key: str | None = Field(
        default=None, max_length=512, description="Write-only. Omit to keep the stored key."
    )
    openai_model: str | None = Field(default=None, max_length=200)
    anthropic_api_key: str | None = Field(
        default=None, max_length=512, description="Write-only. Omit to keep the stored key."
    )
    anthropic_model: str | None = Field(default=None, max_length=200)


class RemediationSettingsUpdate(StrictModel):
    enabled: bool
    max_risk: RiskLevel
    allow_reboot_requiring: bool


class SettingsOut(StrictModel):
    ai: dict[str, Any]
    remediation: dict[str, Any]
    system: dict[str, Any]


__all__ = [
    "AIProviderKind",
    "AISettingsUpdate",
    "AssetOut",
    "ChatRequest",
    "DeviceOut",
    "DeviceUpdate",
    "DomainVerificationOut",
    "FindingOut",
    "FindingUpdate",
    "GithubAssetCreate",
    "PairingCreate",
    "PairingOut",
    "ProviderTestRequest",
    "RemediationActionOut",
    "RemediationApproveRequest",
    "RemediationJobOut",
    "RemediationPreviewRequest",
    "RemediationSettingsUpdate",
    "ReportCreate",
    "ScanCompareOut",
    "ScanCreate",
    "ScanDetail",
    "ScanOut",
    "SettingsOut",
    "StrictModel",
    "SummarizeRequest",
    "WebsiteAssetCreate",
]
