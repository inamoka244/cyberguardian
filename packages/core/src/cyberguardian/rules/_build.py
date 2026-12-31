"""Shared helpers for catalogue modules."""

from __future__ import annotations

from cyberguardian.contracts.checks import CheckRef, RemediationAdvice
from cyberguardian.contracts.enums import Severity

MDN_HEADERS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"
OWASP_HEADERS = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
OWASP_TLS = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"


def make(
    check_id: str,
    scanner: str,
    title: str,
    category: str,
    severity: Severity,
    description: str,
    remediation: str,
    *,
    references: list[str] | None = None,
    manual_steps: list[str] | None = None,
    action_id: str | None = None,
    warning_severity: Severity | None = None,
    requires_admin: bool = False,
    extended: bool = False,
    tags: list[str] | None = None,
    weight: int = 100,
) -> CheckRef:
    return CheckRef(
        id=check_id,
        scanner=scanner,
        title=title,
        category=category,
        severity_on_fail=severity,
        severity_on_warning=warning_severity,
        description=description,
        remediation=RemediationAdvice(summary=remediation, action_id=action_id, manual_steps=manual_steps or []),
        references=references or [],
        tags=tags or [],
        requires_admin=requires_admin,
        extended=extended,
        weight=weight,
    )
