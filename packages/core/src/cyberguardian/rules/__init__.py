"""Check catalogue: every check CyberGuardian can run.

The catalogue is *data*, declared once and consumed by scanners, the scoring
engine, the report generator, ``docs/check-catalog.md`` (generated from this
module) and the frontend. Severities are assigned here, deterministically, and
never by an AI model.
"""

from __future__ import annotations

from cyberguardian.contracts.checks import CheckRef, RemediationAdvice
from cyberguardian.contracts.enums import Severity
from cyberguardian.rules.catalog import github, website, windows

_REGISTRY: dict[str, CheckRef] = {}


def register(check: CheckRef) -> CheckRef:
    if check.id in _REGISTRY:
        msg = f"duplicate check id: {check.id}"
        raise ValueError(msg)
    _REGISTRY[check.id] = check
    return check


def _register_all() -> None:
    for module in (website, github, windows):
        for check in module.CHECKS:
            register(check)


_register_all()


def get_check(check_id: str) -> CheckRef:
    try:
        return _REGISTRY[check_id]
    except KeyError as exc:  # pragma: no cover - defensive
        msg = f"unknown check id: {check_id}"
        raise KeyError(msg) from exc


def all_checks() -> list[CheckRef]:
    return list(_REGISTRY.values())


def checks_for_scanner(scanner: str, *, extended: bool = False) -> list[CheckRef]:
    """Checks for *scanner*. Extended checks are included only when ``extended`` is True."""
    return [c for c in _REGISTRY.values() if c.scanner == scanner and (extended or not c.extended)]


def actions_catalog() -> dict[str, RemediationAdvice]:
    """Map of ``action_id -> advice`` for every check that has an automated action."""
    return {c.remediation.action_id: c.remediation for c in _REGISTRY.values() if c.remediation.action_id}


def severity_on_warning(check: CheckRef) -> Severity:
    """Severity for a WARNING result: explicit override or one level below fail."""
    if check.severity_on_warning is not None:
        return check.severity_on_warning
    order = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFORMATIONAL,
    ]
    idx = order.index(check.severity_on_fail)
    return order[min(idx + 1, len(order) - 1)]


__all__ = [
    "actions_catalog",
    "all_checks",
    "checks_for_scanner",
    "get_check",
    "register",
    "severity_on_warning",
]
