"""Contract-level tests: validation invariants that the whole product relies on."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from cyberguardian.contracts import (
    CheckRef,
    CheckResult,
    CheckStatus,
    Confidence,
    Finding,
    FindingStatus,
    RemediationAdvice,
    Scan,
    ScanType,
    Severity,
    compare_scans,
    inconclusive,
    summarize_results,
)


def _ref(**kw) -> CheckRef:
    base = {
        "id": "test.check",
        "scanner": "test",
        "title": "Test",
        "category": "test",
        "severity_on_fail": Severity.HIGH,
        "description": "d",
        "remediation": RemediationAdvice(summary="r"),
    }
    base.update(kw)
    return CheckRef(**base)


def test_check_ids_must_be_namespaced():
    with pytest.raises(ValidationError):
        _ref(id="bad id")
    with pytest.raises(ValidationError):
        _ref(id="noseparator")


def test_check_ref_is_frozen():
    ref = _ref()
    with pytest.raises(ValidationError):
        ref.title = "changed"


def test_naive_timestamps_are_rejected():
    with pytest.raises(ValidationError, match="timezone-aware"):
        Finding(
            asset_id="a",
            asset_label="l",
            asset_type="website",
            scanner="website",
            scan_id="s",
            check_id="x.y",
            title="t",
            description="d",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            detected_at=datetime(2026, 1, 1),
        )


def test_finding_defaults_and_open_state():
    f = Finding(
        asset_id="a",
        asset_label="l",
        asset_type="website",
        scanner="website",
        scan_id="s",
        check_id="x.y",
        title="t",
        description="d",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
    )
    assert f.id.startswith("fnd_") and len(f.id) == 36
    assert f.status is FindingStatus.OPEN and f.is_open
    assert f.detected_at.tzinfo is not None
    assert f.remediation_available is False
    f.status = FindingStatus.RESOLVED
    assert not f.is_open


def test_finding_extra_fields_are_forbidden_by_default():
    with pytest.raises(ValidationError):
        Finding(
            asset_id="a",
            asset_label="l",
            asset_type="website",
            scanner="website",
            scan_id="s",
            check_id="x.y",
            title="t",
            description="d",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            unexpected="field",
        )


def test_scan_excludes_internal_meta_when_serialised():
    scan = Scan(type=ScanType.WEBSITE, asset_id="a", target="example.com", meta={"secret": "x"})
    data = scan.model_dump(mode="json")
    assert "meta" not in data
    assert data["type"] == "website"
    assert not scan.is_terminal


def test_inconclusive_only_accepts_inconclusive_statuses():
    ref = _ref()
    for status in (CheckStatus.ERROR, CheckStatus.NOT_SUPPORTED, CheckStatus.UNKNOWN):
        res = inconclusive(ref, status, "msg", error="e" if status is CheckStatus.ERROR else None)
        assert res.severity is None and res.confidence is Confidence.HIGH
    with pytest.raises(ValueError):
        inconclusive(ref, CheckStatus.FAIL, "nope")


def test_inconclusive_result_has_no_remediation():
    res = inconclusive(_ref(), CheckStatus.NOT_SUPPORTED, "n/a")
    assert res.remediation is not None  # guidance is still useful for the user
    assert res.severity is None


def _result(check_id: str, status: CheckStatus, sev: Severity | None = None) -> CheckResult:
    return CheckResult(check_id=check_id, status=status, title="t", severity=sev)


def test_summarize_results_counts():
    results = [
        _result("a.b", CheckStatus.PASS),
        _result("a.c", CheckStatus.FAIL, Severity.HIGH),
        _result("a.d", CheckStatus.WARNING, Severity.LOW),
        _result("a.e", CheckStatus.NOT_SUPPORTED),
        _result("a.f", CheckStatus.ERROR),
    ]
    s = summarize_results(results, "1.0.0")
    assert s.status_counts == {"pass": 1, "fail": 1, "warning": 1, "not_supported": 1, "error": 1}
    assert s.severity_counts == {"high": 1, "low": 1}
    assert s.findings_total == 2
    assert s.coverage == pytest.approx(3 / 5)
    assert s.score is None  # scoring is the rules engine's job


def test_summarize_results_rejects_non_results():
    with pytest.raises(TypeError):
        summarize_results([{"check_id": "x"}])  # type: ignore[list-item]


def test_compare_scans_detects_fixed_introduced_and_still_failing():
    base = [
        {"check_id": "a.b", "status": "fail", "severity": "high"},
        {"check_id": "a.c", "status": "fail", "severity": "low"},
    ]
    head = [
        {"check_id": "a.b", "status": "pass", "severity": None},
        {"check_id": "a.c", "status": "warning", "severity": "low"},
        {"check_id": "a.d", "status": "fail", "severity": "medium"},
    ]
    fixed, introduced, still = compare_scans(base, head)
    assert fixed == ["a.b"] and introduced == ["a.d"] and still == ["a.c"]


def test_utc_serialisation_round_trip():
    scan = Scan(type=ScanType.DEVICE, asset_id="a", target="dev")
    scan.created_at = datetime.now(UTC) + timedelta(seconds=1)
    data = scan.model_dump(mode="json")
    assert Scan.model_validate(data).created_at == scan.created_at
