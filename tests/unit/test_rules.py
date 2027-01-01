"""Tests for the check catalogue and the deterministic scoring engine."""

from __future__ import annotations

import pytest

from cyberguardian.contracts import CheckRef, CheckResult, CheckStatus, RemediationAdvice, Severity
from cyberguardian.rules import actions_catalog, all_checks, checks_for_scanner, get_check, register
from cyberguardian.rules.scoring import (
    PENALTIES,
    SCORING_VERSION,
    category_cap,
    grade_for,
    overall_score,
    result_penalty,
    score_results,
)
from cyberguardian.rules.verdicts import verdict


def _res(check_id: str, status: CheckStatus, sev: Severity | None) -> CheckResult:
    return CheckResult(check_id=check_id, status=status, title="t", severity=sev)


# ---------------------------------------------------------------- catalogue


def test_catalogue_is_unique_and_well_formed():
    ids = [c.id for c in all_checks()]
    assert len(ids) == len(set(ids)), "check ids must be unique"
    assert len(ids) >= 75
    prefixes = {"website": "web.", "github": "gh.", "windows": "win."}
    for c in all_checks():
        assert c.id.startswith(prefixes[c.scanner]), c.id
        assert c.references, f"{c.id} must cite public documentation"
        for url in c.references:
            assert url.startswith("https://"), f"{c.id} has a non-https reference: {url}"
        assert c.remediation.summary


def test_catalogue_has_expected_scanners():
    for scanner, minimum in (("website", 20), ("github", 20), ("windows", 25)):
        assert len(checks_for_scanner(scanner)) >= minimum


def test_extended_checks_are_excluded_by_default():
    basic = {c.id for c in checks_for_scanner("website")}
    extended = {c.id for c in checks_for_scanner("website", extended=True)}
    assert basic < extended
    assert all(not get_check(cid).extended for cid in basic)


def test_register_rejects_duplicates():
    dup = CheckRef(
        id="dup.check",
        scanner="x",
        title="t",
        category="c",
        severity_on_fail=Severity.LOW,
        description="d",
        remediation=RemediationAdvice(summary="r"),
    )
    register(dup)
    with pytest.raises(ValueError, match="duplicate"):
        register(dup)


def test_get_check_unknown_id():
    with pytest.raises(KeyError):
        get_check("nope.nope")


def test_actions_in_catalogue_resolve_to_windows_actions():
    actions = actions_catalog()
    assert set(actions) == {
        "win.enable_defender_realtime",
        "win.enable_firewall_profiles",
        "win.enable_rdp_nla",
        "win.enable_uac",
        "win.disable_smb1",
    }
    # every action id is referenced by at least one check
    referenced = {c.remediation.action_id for c in all_checks() if c.remediation.action_id}
    assert referenced == set(actions)


def test_informational_checks_never_penalise():
    for c in all_checks():
        if c.severity_on_fail is Severity.INFORMATIONAL:
            assert c.severity_on_warning is None


# ---------------------------------------------------------------- verdict helper


def test_verdict_fail_uses_catalogue_severity_and_guidance():
    r = verdict("web.headers.hsts", CheckStatus.FAIL, observed="missing", message="No HSTS header")
    assert r.severity is Severity.HIGH
    assert r.remediation is not None and r.remediation.summary
    assert r.references


def test_verdict_warning_downgrades_one_level():
    r = verdict("web.headers.hsts", CheckStatus.WARNING, observed="max-age=100")
    assert r.severity is Severity.LOW


def test_verdict_warning_honours_explicit_override():
    r = verdict("web.cookies.secure_attributes", CheckStatus.WARNING, observed="no SameSite")
    assert r.severity is Severity.LOW  # explicit warning severity


def test_verdict_pass_and_inconclusive_have_no_severity():
    assert verdict("web.headers.hsts", CheckStatus.PASS).severity is None
    assert verdict("web.headers.hsts", CheckStatus.NOT_SUPPORTED, message="n/a").severity is None
    assert verdict("web.headers.hsts", CheckStatus.PASS).remediation is None


def test_verdict_rejects_unknown_check():
    with pytest.raises(KeyError):
        verdict("nope.nope", CheckStatus.PASS)


# ---------------------------------------------------------------- scoring


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (Severity.CRITICAL, 40),
        (Severity.HIGH, 25),
        (Severity.MEDIUM, 12),
        (Severity.LOW, 5),
        (Severity.INFORMATIONAL, 0),
    ],
)
def test_penalty_table(severity: Severity, expected: int):
    assert PENALTIES[severity] == expected
    assert result_penalty(_res("x.y", CheckStatus.FAIL, severity)) == expected


def test_warning_is_half_penalty_rounded_up():
    assert result_penalty(_res("x.y", CheckStatus.WARNING, Severity.HIGH)) == 13  # 12.5 -> 13
    assert result_penalty(_res("x.y", CheckStatus.WARNING, Severity.MEDIUM)) == 6
    assert result_penalty(_res("x.y", CheckStatus.WARNING, Severity.LOW)) == 3  # 2.5 -> 3


def test_pass_and_inconclusive_score_zero_penalty():
    for status in (
        CheckStatus.PASS,
        CheckStatus.UNKNOWN,
        CheckStatus.NOT_SUPPORTED,
        CheckStatus.ERROR,
    ):
        assert result_penalty(_res("x.y", status, None)) == 0


def test_perfect_scan_scores_100():
    results = [_res(c.id, CheckStatus.PASS, None) for c in checks_for_scanner("website")]
    s = score_results(results)
    assert s.score == 100 and s.grade == "A" and s.coverage == 1.0
    assert s.scoring_version == SCORING_VERSION


def test_single_high_header_failure():
    results = [_res(c.id, CheckStatus.PASS, None) for c in checks_for_scanner("website")]
    results = [
        r if r.check_id != "web.headers.hsts" else _res(r.check_id, CheckStatus.FAIL, Severity.HIGH) for r in results
    ]
    assert score_results(results).score == 75


def test_category_cap_limits_damage_from_one_area():
    # Break three transport checks worth 40 + 25 + 25 = 90 → capped at 35
    results = [
        _res("web.https.available", CheckStatus.FAIL, Severity.CRITICAL),
        _res("web.https.redirect", CheckStatus.FAIL, Severity.HIGH),
        _res("web.tls.certificate_valid", CheckStatus.FAIL, Severity.CRITICAL),
    ]
    assert score_results(results).score == 65


def test_multiple_categories_accumulate():
    results = [
        _res("web.https.available", CheckStatus.FAIL, Severity.CRITICAL),  # transport → 35 (capped)
        _res("web.headers.hsts", CheckStatus.FAIL, Severity.HIGH),  # headers → 25
    ]
    assert score_results(results).score == 40
    assert score_results(results).grade == "D"


def test_score_never_negative():
    results = [_res(c.id, CheckStatus.FAIL, c.severity_on_fail) for c in checks_for_scanner("windows")]
    s = score_results(results)
    assert s.score == 0 and s.grade == "F"
    assert s.findings_total == len(results)


def test_inconclusive_results_reduce_coverage_but_not_score():
    results = [_res(c.id, CheckStatus.PASS, None) for c in checks_for_scanner("windows")]
    results[0] = _res(results[0].check_id, CheckStatus.NOT_SUPPORTED, None)
    results[1] = _res(results[1].check_id, CheckStatus.ERROR, None)
    s = score_results(results)
    assert s.score == 100
    assert s.coverage == pytest.approx((len(results) - 2) / len(results))


def test_unknown_check_results_do_not_crash_scoring():
    s = score_results([_res("ghost.check", CheckStatus.FAIL, Severity.CRITICAL)])
    assert s.score == 60  # no category → uncapped 40 penalty
    assert s.coverage == 1.0


def test_informational_findings_do_not_change_score():
    base = [_res(c.id, CheckStatus.PASS, None) for c in checks_for_scanner("website")]
    with_info = [
        _res("web.dns.caa", CheckStatus.WARNING, Severity.INFORMATIONAL) if r.check_id == "web.dns.caa" else r
        for r in base
    ]
    assert score_results(with_info).score == 100


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (100, "A"),
        (90, "A"),
        (89, "B"),
        (75, "B"),
        (74, "C"),
        (60, "C"),
        (59, "D"),
        (40, "D"),
        (39, "F"),
        (0, "F"),
    ],
)
def test_grade_boundaries(score: int, grade: str):
    assert grade_for(score) == grade
    assert grade_for(None) is None


def test_overall_score_ignores_unscanned_assets():
    assert overall_score([]) is None
    assert overall_score([None, None]) is None
    assert overall_score([80, None, 70]) == 75
    assert overall_score([100]) == 100


def test_core_categories_have_higher_cap():
    assert category_cap("transport") == 35
    assert category_cap("headers") == 25
