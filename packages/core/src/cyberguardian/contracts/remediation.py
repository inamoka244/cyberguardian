"""Remediation contracts.

Remediation in CyberGuardian is *allow-listed*: every automated action is a
pre-defined, reviewed Python/PowerShell unit registered in
:mod:`cyberguardian.remediation.actions`. Neither AI models nor API clients can
introduce new commands.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberguardian.contracts.enums import CheckStatus, RemediationJobStatus, RiskLevel
from cyberguardian.contracts.findings import _require_utc, utcnow

#: Version of the policy engine; stored with every decision for auditability.
POLICY_VERSION = "1.0"

#: How long an approval stays valid after the user confirms a preview.
APPROVAL_TTL_SECONDS = 600

#: Highest risk level the policy allows unless the operator opts in to more.
DEFAULT_MAX_RISK = RiskLevel.MEDIUM

RISK_ORDER: dict[RiskLevel, int] = {RiskLevel.LOW: 1, RiskLevel.MEDIUM: 2, RiskLevel.HIGH: 3}


class RemediationAction(BaseModel):
    """Static, allow-listed definition of an automated action."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(pattern=r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    target: str = Field(default="windows", pattern=r"^[a-z]+$")
    category: str = Field(min_length=1, max_length=64)
    preconditions: list[str] = Field(
        default_factory=list,
        description="Human-readable preconditions the agent verifies before running.",
    )
    required_permissions: list[str] = Field(default_factory=lambda: ["administrator"])
    expected_impact: str = Field(min_length=1, max_length=2000)
    risk: RiskLevel
    execution_summary: str = Field(
        min_length=1,
        max_length=2000,
        description="Plain description of what the agent will execute.",
    )
    verification_check_id: str = Field(min_length=1, max_length=128)
    rollback_available: bool = Field(
        default=False, description="True ONLY when rollback is implemented and covered by tests."
    )
    rollback_summary: str | None = None
    requires_reboot: bool = False
    related_check_ids: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    def affects(self, check_id: str) -> bool:
        return check_id in self.related_check_ids


class ChangePreview(BaseModel):
    """One setting the action would change, with its current and proposed values."""

    setting: str = Field(min_length=1, max_length=256)
    path: str = Field(min_length=1, max_length=512, description="Registry path, cmdlet or policy name.")
    current: str | None = None
    proposed: str = Field(min_length=1, max_length=512)
    description: str = Field(default="", max_length=1000)


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    allowed: bool
    reasons: list[str] = Field(default_factory=list)
    policy_version: str = POLICY_VERSION


class RemediationPreview(BaseModel):
    """What *would* happen if an action ran. Shown to the user before approval."""

    action_id: str
    device_id: str
    finding_id: str | None = None
    action: RemediationAction
    decision: PolicyDecision
    changes: list[ChangePreview] = Field(default_factory=list)
    risk: RiskLevel
    requires_admin: bool
    rollback_available: bool
    verification_check_id: str
    requires_reboot: bool
    current_state: dict[str, Any] = Field(
        default_factory=dict,
        description="Latest observed values for the affected settings (from the last scan).",
    )
    preview_hash: str = Field(min_length=64, max_length=64)
    expires_at: datetime
    created_at: datetime = Field(default_factory=utcnow)

    _tz_expires = field_validator("expires_at")(_require_utc)
    _tz_created = field_validator("created_at")(_require_utc)


class RemediationApproval(BaseModel):
    """Explicit user confirmation bound to one preview."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(min_length=8, max_length=128)
    preview_hash: str = Field(min_length=64, max_length=64)
    action_id: str
    device_id: str
    finding_id: str | None = None
    approved_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    used_job_id: str | None = None

    _tz_approved = field_validator("approved_at")(_require_utc)
    _tz_expires = field_validator("expires_at")(_require_utc)

    @property
    def used(self) -> bool:
        return self.used_job_id is not None


class RemediationJob(BaseModel):
    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(min_length=8, max_length=128)
    approval_id: str = Field(min_length=8, max_length=128)
    action_id: str
    device_id: str
    finding_id: str | None = None
    status: RemediationJobStatus = RemediationJobStatus.AWAITING_AGENT
    task_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    before: dict[str, Any] = Field(default_factory=dict)
    after: dict[str, Any] = Field(default_factory=dict)
    verification_status: CheckStatus | None = None
    output: str = Field(default="", max_length=8000)
    error: str | None = Field(default=None, max_length=2000)
    rollback_available: bool = False
    rollback_job_id: str | None = None
    is_rollback: bool = False
    risk: RiskLevel

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_started = field_validator("started_at")(_require_utc)
    _tz_finished = field_validator("finished_at")(_require_utc)


__all__ = [
    "APPROVAL_TTL_SECONDS",
    "DEFAULT_MAX_RISK",
    "POLICY_VERSION",
    "RISK_ORDER",
    "ChangePreview",
    "PolicyDecision",
    "RemediationAction",
    "RemediationApproval",
    "RemediationJob",
    "RemediationPreview",
]
