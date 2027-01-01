"""Report rendering tests."""

from __future__ import annotations

import json

from cyberguardian.contracts import (
    Asset,
    AssetType,
    Confidence,
    Finding,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
)
from cyberguardian.reports import (
    build_report_data,
    make_report,
    render_html,
    render_json,
    render_markdown,
)


def _inputs():
    asset = Asset(
        type=AssetType.WEBSITE,
        name="Example",
        target="example.com",
        latest_score=75,
        latest_grade="B",
    )
    scan = Scan(type=ScanType.WEBSITE, asset_id=asset.id, target="example.com", status=ScanStatus.COMPLETED)
    scan.summary.score = 75
    scan.summary.grade = "B"
    scan.summary.coverage = 1.0
    scan.results = [
        {
            "check_id": "web.headers.hsts",
            "status": "fail",
            "severity": "high",
            "observed": "Header missing",
        }
    ]
    findings = [
        Finding(
            asset_id=asset.id,
            asset_label="Example",
            asset_type="website",
            scanner="website",
            scan_id=scan.id,
            check_id="web.headers.hsts",
            title="HSTS missing",
            description="No HSTS header.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            observed="Header missing",
            references=["https://example.org/ref"],
        )
    ]
    return asset, scan, findings


def test_markdown_report_contains_scores_findings_and_checks():
    asset, scan, findings = _inputs()
    data = build_report_data([scan], findings, [asset], title="Weekly report")
    md = render_markdown(data)
    assert md.startswith("# Weekly report") and "**1** scan(s)" in md
    assert "### [HIGH] HSTS missing" in md and "https://example.org/ref" in md
    assert "| `web.headers.hsts` | fail | high |" in md
    assert "deterministic" in md


def test_html_report_is_self_contained_and_escapes():
    asset, scan, findings = _inputs()
    findings[0].title = "<script>alert(1)</script>"
    data = build_report_data([scan], findings, [asset], title="Report <b>", ai_summary="Summary text")
    out = render_html(data)
    assert "<script>alert(1)</script>" not in out and "&lt;script&gt;" in out
    assert (
        out.startswith("<!doctype html>")
        and "Summary text" in out
        and "https://" not in out.split("<style>")[1].split("</style>")[0]
    )
    assert "@import" not in out and "<script" not in out


def test_json_report_round_trips():
    asset, scan, findings = _inputs()
    data = build_report_data([scan], findings, [asset], title="R")
    parsed = json.loads(render_json(data))
    assert parsed["findings"][0]["severity"] == "high" and parsed["scans"][0]["score"] == 75


def test_make_report_stores_every_requested_format():
    asset, scan, findings = _inputs()
    report = make_report([scan], findings, [asset], title="R", formats=["markdown", "html", "json"])
    assert set(report.content) == {"markdown", "html", "json"} and report.size_bytes() > 1000
    assert report.ai_summary_included is False
