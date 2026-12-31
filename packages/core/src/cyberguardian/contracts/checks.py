"""Check catalogue entries and check results.

A *check* is a single, deterministic, documented test (for example
``win.firewall.enabled``). Checks are declared in
:mod:`cyberguardian.rules.catalog` and executed by scanners or collectors.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from cyberguardian.contracts.enums import CheckStatus, Confidence, Severity

#: Stable, machine-readable identifier, e.g. ``web.headers.hsts``.
CheckId = str


class RemediationAdvice(BaseModel):
    """Deterministic, human-written guidance attached to a check."""

    summary: str = Field(min_length=1, max_length=2000)
    action_id: str | None = Field(
        default=None,
        description="Identifier of an allow-listed automated remediation action, if one exists.",
    )
    manual_steps: list[str] = Field(default_factory=list, max_length=20)


class CheckRef(BaseModel):
    """Static definition of a check (part of the rules engine, never AI generated)."""

    model_config = ConfigDict(frozen=True)

    id: CheckId = Field(pattern=r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")
    scanner: str = Field(description="Scanner identifier, e.g. 'website', 'github', 'windows'")
    title: str = Field(min_length=1, max_length=200)
    category: str = Field(min_length=1, max_length=64)
    severity_on_fail: Severity
    severity_on_warning: Severity | None = Field(
        default=None,
        description="Severity used when the check reports WARNING; omitted means downgrade one level.",
    )
    description: str = Field(min_length=1, max_length=2000)
    remediation: RemediationAdvice
    references: list[str] = Field(
        default_factory=list,
        description="Public reference URLs (vendor documentation, OWASP, NIST CSF).",
    )
    tags: list[str] = Field(default_factory=list)
    requires_admin: bool = Field(
        default=False, description="Whether the collector needs elevated privileges on Windows."
    )
    extended: bool = Field(
        default=False,
        description="Only runs for verified assets (domain ownership verification).",
    )
    weight: int = Field(default=100, ge=0, le=400, description="Scoring weight override; see rules.scoring.")


class CheckResult(BaseModel):
    """Outcome of executing one check against one target."""

    model_config = ConfigDict(validate_assignment=True)

    check_id: CheckId
    status: CheckStatus
    title: str = Field(min_length=1, max_length=200)
    severity: Severity | None = Field(
        default=None,
        description="Severity assigned by the deterministic rules engine. None for PASS/inconclusive.",
    )
    confidence: Confidence = Confidence.HIGH
    observed: str = Field(default="", max_length=4000, description="What was actually observed, in plain language.")
    message: str = Field(default="", max_length=4000, description="Human-readable explanation of the verdict.")
    evidence: dict[str, JsonValue] = Field(
        default_factory=dict,
        description="Structured, non-secret evidence supporting the verdict.",
    )
    references: list[str] = Field(default_factory=list)
    remediation: RemediationAdvice | None = None
    error: str | None = Field(default=None, max_length=2000, description="Error text when status is ERROR.")
    raw: dict[str, Any] | None = Field(
        default=None,
        exclude=True,
        repr=False,
        description="Internal raw payload that is never serialised into findings.",
    )


def inconclusive(check: CheckRef, status: CheckStatus, message: str, *, error: str | None = None) -> CheckResult:
    """Build an ERROR / NOT_SUPPORTED / UNKNOWN result for *check*."""
    if status not in (CheckStatus.UNKNOWN, CheckStatus.NOT_SUPPORTED, CheckStatus.ERROR):
        msg = "inconclusive() only builds UNKNOWN, NOT_SUPPORTED or ERROR results"
        raise ValueError(msg)
    return CheckResult(
        check_id=check.id,
        status=status,
        title=check.title,
        severity=None,
        confidence=Confidence.HIGH,
        message=message,
        error=error,
        references=list(check.references),
        remediation=check.remediation.model_copy(),
    )
