"""Tiny CVSS v3.0/v3.1 base-score calculator.

Many OSV records only publish a CVSS *vector*. To avoid labelling every such advisory
"medium", CyberGuardian computes the base score locally using the CVSS 3.1 specification
(https://www.first.org/cvss/v3.1/specification-document), section 7.1.
"""

from __future__ import annotations

import math
import re

VECTOR_RE = re.compile(r"CVSS:3\.[01]/((?:[A-Z]{1,2}:[A-Za-z]/?)+)")

WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},  # unchanged scope; changed scope handled below
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def parse_vector(vector: str) -> dict[str, str] | None:
    m = VECTOR_RE.search(vector or "")
    if not m:
        return None
    metrics: dict[str, str] = {}
    for part in m.group(1).split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v
    required = {"AV", "AC", "PR", "UI", "C", "I", "A"}
    return metrics if required <= set(metrics) else None


def _roundup(value: float) -> float:
    # CVSS 3.1 Roundup: smallest number with one decimal place >= value.
    return math.ceil(value * 10 - 1e-9) / 10


def _round(value: float, version: str) -> float:
    if version == "3.0":
        return round(value + 1e-9, 1)  # v3.0 rounds to the nearest single decimal
    return _roundup(value)


def base_score(metrics: dict[str, str], *, version: str = "3.1") -> float | None:
    try:
        scope_changed = metrics.get("S", "U").upper() == "C"
        av = WEIGHTS["AV"][metrics["AV"]]
        ac = WEIGHTS["AC"][metrics["AC"]]
        pr = (PR_CHANGED if scope_changed else WEIGHTS["PR"])[metrics["PR"]]
        ui = WEIGHTS["UI"][metrics["UI"]]
        c, i, a = (WEIGHTS[k][metrics[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round(min(1.08 * (impact + exploitability), 10.0), version)
    return _round(min(impact + exploitability, 10.0), version)


def score_from_vector(vector: str) -> float | None:
    metrics = parse_vector(vector)
    if not metrics:
        return None
    version = "3.0" if vector.startswith("CVSS:3.0/") else "3.1"
    return base_score(metrics, version=version)


__all__ = ["base_score", "parse_vector", "score_from_vector"]
