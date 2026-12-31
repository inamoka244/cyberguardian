"""Deterministic scoring engine.

Policy (``SCORING_VERSION`` "1.0.0")
------------------------------------
1. Every check has a severity when it fails, defined in the catalogue.
2. Penalty table by severity of a FAIL result::

       critical = 40   high = 25   medium = 12   low = 5   informational = 0

   A WARNING result is penalised using the severity the rules engine assigned
   to it (normally one level below the fail severity) with the same table,
   halved and rounded up.
3. Penalties are summed per *category*, and each category is capped so that a
   single broken area cannot alone reduce the score below the cap::

       cap(category) = 35 for "core" categories, 25 otherwise

4. ``score = max(0, 100 - sum(capped category penalties))``.
5. Inconclusive results (UNKNOWN / NOT_SUPPORTED / ERROR) carry no penalty and
   reduce *coverage*; the UI always shows coverage next to the score.
6. Informational findings never change the score.

The engine is pure: it never calls an AI model and never reads anything other
than the check results.
"""

from __future__ import annotations

import math

from cyberguardian.contracts.checks import CheckRef, CheckResult
from cyberguardian.contracts.enums import CheckStatus, Severity
from cyberguardian.contracts.findings import ScanSummary, summarize_results
from cyberguardian.rules import get_check, severity_on_warning

SCORING_VERSION = "1.0.0"

PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 12,
    Severity.LOW: 5,
    Severity.INFORMATIONAL: 0,
}

#: Categories whose failure is considered fundamental to the asset's security.
CORE_CATEGORIES: frozenset[str] = frozenset(
    {
        "malware_protection",
        "encryption",
        "network",
        "transport",
        "updates",
        "secrets",
        "boot",
        "access_control",
        "dependencies",
        "branch_protection",
    }
)
CORE_CAP = 35
DEFAULT_CAP = 25

#: Bucket for results whose check id is not in this server's catalogue.
UNKNOWN_CATEGORY = "_uncategorized"

GRADES: tuple[tuple[int, str], ...] = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


def category_cap(category: str) -> int:
    return CORE_CAP if category in CORE_CATEGORIES else DEFAULT_CAP


def grade_for(score: int | None) -> str | None:
    if score is None:
        return None
    for threshold, grade in GRADES:
        if score >= threshold:
            return grade
    return "F"


def result_penalty(result: CheckResult, check: CheckRef | None = None) -> int:
    """Penalty points contributed by one result (0 for pass / inconclusive / informational)."""
    if result.status not in (CheckStatus.FAIL, CheckStatus.WARNING):
        return 0
    severity = result.severity
    if severity is None:  # defensive: a verdict without severity cannot be scored
        return 0
    base = PENALTIES.get(severity, 0)
    if result.status == CheckStatus.WARNING:
        return math.ceil(base / 2)
    if check is not None:
        # Optional per-check weight override (default 100 = 100 %).
        return round(base * check.weight / 100)
    return base


def score_results(results: list[CheckResult]) -> ScanSummary:
    """Score a list of results and return a complete :class:`ScanSummary`."""
    summary = summarize_results(results, SCORING_VERSION)
    per_category: dict[str, int] = {}
    for r in results:
        try:
            check = get_check(r.check_id)
        except KeyError:
            check = None
        penalty = result_penalty(r, check)
        if penalty:
            # Results for checks unknown to this server (e.g. a newer agent) are
            # penalised uncapped so that a reported failure is never silently ignored.
            category = check.category if check is not None else UNKNOWN_CATEGORY
            per_category[category] = per_category.get(category, 0) + penalty
    total = sum(
        points if cat == UNKNOWN_CATEGORY else min(points, category_cap(cat)) for cat, points in per_category.items()
    )
    score = max(0, 100 - total)
    summary.score = score
    summary.grade = grade_for(score)
    return summary


def overall_score(scores: list[int | None]) -> int | None:
    """Mean of the latest scores of assets that have been scanned (None if nothing was scanned)."""
    valid = [s for s in scores if s is not None]
    if not valid:
        return None
    return round(sum(valid) / len(valid))


__all__ = [
    "CORE_CAP",
    "CORE_CATEGORIES",
    "DEFAULT_CAP",
    "GRADES",
    "PENALTIES",
    "SCORING_VERSION",
    "category_cap",
    "grade_for",
    "overall_score",
    "result_penalty",
    "score_results",
    "severity_on_warning",
]
