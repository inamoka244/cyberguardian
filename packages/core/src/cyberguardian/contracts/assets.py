"""Asset and scan-comparison models."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberguardian.contracts.enums import AssetType, Severity
from cyberguardian.contracts.findings import _require_utc, utcnow


class DomainVerification(BaseModel):
    """Proof that the user controls the domain name of a website asset."""

    model_config = ConfigDict(frozen=True)

    method: str = "dns_txt"
    record: str = Field(min_length=1, max_length=255)
    token: str = Field(min_length=16, max_length=128)
    verified_at: datetime | None = None
    attempted_at: datetime | None = None

    _tz_verified = field_validator("verified_at")(_require_utc)
    _tz_attempted = field_validator("attempted_at")(_require_utc)


class Asset(BaseModel):
    """Something CyberGuardian assesses: a website, a GitHub repository or a device."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(default_factory=lambda: f"ast_{uuid4().hex}")
    type: AssetType
    name: str = Field(min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=1024, description="Hostname, owner/repo or device id.")
    created_at: datetime = Field(default_factory=utcnow)
    last_scan_id: str | None = None
    last_scan_at: datetime | None = None
    latest_score: int | None = Field(default=None, ge=0, le=100)
    latest_grade: str | None = None
    open_findings: dict[str, int] = Field(default_factory=dict, description="Open findings per severity.")
    verification: DomainVerification | None = Field(
        default=None,
        description="Present for website assets that have started domain verification.",
    )
    notes: str = Field(default="", max_length=2000)
    demo: bool = False

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_last = field_validator("last_scan_at")(_require_utc)

    @property
    def verified(self) -> bool:
        return self.verification is not None and self.verification.verified_at is not None


class ScanDelta(BaseModel):
    """Difference between two scans of the same asset."""

    base_scan_id: str
    head_scan_id: str
    score_before: int | None
    score_after: int | None
    fixed: list[str] = Field(default_factory=list, description="Check ids that no longer fail/warn.")
    introduced: list[str] = Field(default_factory=list, description="Check ids that newly fail/warn.")
    severity_delta: dict[str, int] = Field(default_factory=dict, description="Change in count per severity.")
    unchanged: int = 0
    still_failing: list[str] = Field(default_factory=list)

    @property
    def improved(self) -> bool:
        if self.score_before is None or self.score_after is None:
            return len(self.introduced) == 0 and len(self.fixed) > 0
        return self.score_after > self.score_before or (len(self.introduced) == 0 and len(self.fixed) > 0)


def compare_scans(
    base_results: list[dict[str, Any]], head_results: list[dict[str, Any]]
) -> tuple[list[str], list[str], list[str]]:
    """Compare two lists of serialised ``CheckResult`` dicts.

    Returns ``(fixed, introduced, still_failing)`` check ids.
    """

    def failing(results: list[dict[str, Any]]) -> dict[str, str | None]:
        return {r["check_id"]: r.get("severity") for r in results if r.get("status") in ("fail", "warning")}

    before = failing(base_results)
    after = failing(head_results)
    fixed = sorted(set(before) - set(after))
    introduced = sorted(set(after) - set(before))
    still = sorted(set(before) & set(after))
    return fixed, introduced, still


__all__ = ["Asset", "AssetType", "DomainVerification", "ScanDelta", "Severity", "compare_scans"]
