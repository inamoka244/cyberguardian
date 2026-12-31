"""Finding and scan models.

Findings are *evidence-based*: every finding points at the check that produced
it, the scan during which it was detected and the evidence observed at that time.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from cyberguardian.contracts.checks import CheckId, RemediationAdvice
from cyberguardian.contracts.enums import (
    CheckStatus,
    Confidence,
    FindingStatus,
    ScanStatus,
    ScanType,
    Severity,
)


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    """Return a prefixed random identifier (``prefix_<uuid4 hex>``)."""
    return f"{prefix}_{uuid4().hex}"


def _require_utc(v: datetime | None) -> datetime | None:
    if v is None:
        return None
    if v.tzinfo is None:
        msg = "timestamps must be timezone-aware"
        raise ValueError(msg)
    return v.astimezone(UTC)


class Finding(BaseModel):
    """A single security weakness or observation detected on an asset."""

    model_config = ConfigDict(validate_assignment=True, extra="forbid")

    id: str = Field(default_factory=lambda: new_id("fnd"))
    asset_id: str = Field(min_length=1, max_length=128)
    asset_label: str = Field(min_length=1, max_length=512)
    asset_type: str = Field(min_length=1, max_length=32)
    scanner: str = Field(min_length=1, max_length=64)
    scan_id: str = Field(min_length=1, max_length=128)
    check_id: CheckId
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity
    confidence: Confidence
    status: FindingStatus = FindingStatus.OPEN
    evidence: dict[str, JsonValue] = Field(default_factory=dict)
    observed: str = Field(default="", max_length=4000)
    detected_at: datetime = Field(default_factory=utcnow)
    remediation_available: bool = Field(
        default=False,
        description="True when an allow-listed automated action exists for this finding.",
    )
    remediation: RemediationAdvice | None = None
    references: list[str] = Field(default_factory=list)
    status_updated_at: datetime | None = None
    status_note: str | None = Field(default=None, max_length=2000)
    demo: bool = Field(default=False, description="True only for records created by the labelled demo workspace.")
    meta: dict[str, Any] = Field(default_factory=dict, exclude=True)

    _tz_detected = field_validator("detected_at")(_require_utc)
    _tz_updated = field_validator("status_updated_at")(_require_utc)

    @property
    def is_open(self) -> bool:
        return self.status in (FindingStatus.OPEN, FindingStatus.IN_PROGRESS)


class ScanSummary(BaseModel):
    """Aggregated outcome of a scan."""

    score: int | None = Field(default=None, ge=0, le=100)
    grade: str | None = None
    coverage: float | None = Field(default=None, ge=0, le=1)
    status_counts: dict[str, int] = Field(default_factory=dict)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    findings_total: int = 0
    checks_total: int = 0
    scoring_version: str | None = None


class Scan(BaseModel):
    """A scan execution record."""

    model_config = ConfigDict(validate_assignment=True, extra="forbid")

    id: str = Field(default_factory=lambda: new_id("scn"))
    type: ScanType
    asset_id: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=1024)
    status: ScanStatus = ScanStatus.QUEUED
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    summary: ScanSummary = Field(default_factory=ScanSummary)
    error: str | None = Field(default=None, max_length=2000)
    device_id: str | None = None
    agent_task_id: str | None = None
    extended: bool = Field(default=False, description="Whether extended (verified-owner) checks ran.")
    options: dict[str, Any] = Field(default_factory=dict)
    results: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Serialised CheckResult list (evidence for every check, including passes).",
    )
    demo: bool = False
    meta: dict[str, Any] = Field(default_factory=dict, exclude=True)

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_started = field_validator("started_at")(_require_utc)
    _tz_finished = field_validator("finished_at")(_require_utc)

    @property
    def is_terminal(self) -> bool:
        return self.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}


def summarize_results(results: list[Any], scoring_version: str | None = None) -> ScanSummary:
    """Build a :class:`ScanSummary` from a list of :class:`CheckResult` objects.

    Scores are filled in by :func:`cyberguardian.rules.scoring.score_results`; this helper
    only aggregates counts so that it stays independent from the scoring policy.
    """
    from cyberguardian.contracts.checks import CheckResult  # local import to avoid a cycle

    if not all(isinstance(r, CheckResult) for r in results):
        msg = "summarize_results expects CheckResult objects"
        raise TypeError(msg)

    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    verdicts = 0
    for r in results:
        status_counts[r.status.value] = status_counts.get(r.status.value, 0) + 1
        if r.status in (CheckStatus.FAIL, CheckStatus.WARNING) and r.severity is not None:
            sev = r.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        if r.status in (CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.WARNING):
            verdicts += 1

    coverage = (verdicts / len(results)) if results else None
    return ScanSummary(
        coverage=coverage,
        status_counts=status_counts,
        severity_counts=severity_counts,
        findings_total=sum(severity_counts.values()),
        checks_total=len(results),
        scoring_version=scoring_version,
    )
