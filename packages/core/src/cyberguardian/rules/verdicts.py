"""Rule helpers shared by scanners."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cyberguardian.contracts.checks import CheckResult
from cyberguardian.contracts.enums import CheckStatus, Confidence, Severity
from cyberguardian.rules import get_check, severity_on_warning


def verdict(
    check_id: str,
    status: CheckStatus,
    *,
    observed: str = "",
    message: str = "",
    evidence: Mapping[str, Any] | None = None,
    confidence: Confidence = Confidence.HIGH,
    severity: Severity | None = None,
    error: str | None = None,
    raw: Mapping[str, Any] | None = None,
) -> CheckResult:
    """Create a scored :class:`CheckResult` for a catalogue check.

    Severity is derived from the catalogue: FAIL → ``severity_on_fail``; WARNING →
    ``severity_on_warning`` (or one level lower); other statuses → None. An explicit
    *severity* override is honoured only for FAIL/WARNING results.
    """
    check = get_check(check_id)
    if status in (CheckStatus.FAIL, CheckStatus.WARNING):
        if severity is not None:
            assigned = severity
        elif status == CheckStatus.FAIL:
            assigned = check.severity_on_fail
        else:
            assigned = severity_on_warning(check)
    else:
        assigned = None

    remediation = check.remediation.model_copy() if status in (CheckStatus.FAIL, CheckStatus.WARNING) else None
    return CheckResult(
        check_id=check_id,
        status=status,
        title=check.title,
        severity=assigned,
        confidence=confidence,
        observed=observed,
        message=message,
        evidence=dict(evidence or {}),
        references=list(check.references),
        remediation=remediation,
        error=error,
        raw=dict(raw) if raw else None,
    )


__all__ = ["verdict"]
