"""Report rendering: Markdown, JSON and a self-contained HTML document."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any

from cyberguardian.contracts.assets import Asset
from cyberguardian.contracts.enums import Severity
from cyberguardian.contracts.findings import Finding, Scan
from cyberguardian.contracts.reports import Report

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.asset_label, f.check_id))


def build_report_data(
    scans: list[Scan],
    findings: list[Finding],
    assets: list[Asset],
    *,
    title: str,
    subtitle: str = "",
    ai_summary: str | None = None,
) -> dict[str, Any]:
    asset_by_id = {a.id: a for a in assets}
    return {
        "title": title,
        "subtitle": subtitle,
        "generated_at": datetime.now(UTC).isoformat(),
        "ai_summary": ai_summary,
        "scans": [
            {
                "id": s.id,
                "type": s.type.value,
                "target": s.target,
                "asset": asset_by_id[s.asset_id].name if s.asset_id in asset_by_id else s.target,
                "status": s.status.value,
                "score": s.summary.score,
                "grade": s.summary.grade,
                "coverage": s.summary.coverage,
                "severity_counts": s.summary.severity_counts,
                "status_counts": s.summary.status_counts,
                "scoring_version": s.summary.scoring_version,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "finished_at": s.finished_at.isoformat() if s.finished_at else None,
                "checks": s.results,
            }
            for s in scans
        ],
        "findings": [
            {
                "id": f.id,
                "asset": f.asset_label,
                "scanner": f.scanner,
                "check_id": f.check_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "status": f.status.value,
                "observed": f.observed,
                "detected_at": f.detected_at.isoformat(),
                "remediation": f.remediation.summary if f.remediation else None,
                "remediation_available": f.remediation_available,
                "references": f.references,
                "evidence": f.evidence,
            }
            for f in _sorted(findings)
        ],
        "summary": {
            "scans": len(scans),
            "findings": len(findings),
            "by_severity": _count(findings),
            "assets": [
                {
                    "name": a.name,
                    "type": a.type.value,
                    "target": a.target,
                    "score": a.latest_score,
                    "grade": a.latest_grade,
                }
                for a in assets
            ],
        },
    }


def _count(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.severity.value] = out.get(f.severity.value, 0) + 1
    return out


# ------------------------------------------------------------------ markdown


def render_markdown(data: dict[str, Any]) -> str:
    lines: list[str] = [f"# {data['title']}", ""]
    if data.get("subtitle"):
        lines += [data["subtitle"], ""]
    lines += [f"Generated: {data['generated_at']}", "", "## Executive summary", ""]
    s = data["summary"]
    by = s["by_severity"]
    lines.append(
        f"This report covers **{s['scans']}** scan(s) across **{len(s['assets'])}** asset(s) and lists **{s['findings']}** finding(s): "
        f"{by.get('critical', 0)} critical, {by.get('high', 0)} high, {by.get('medium', 0)} medium, {by.get('low', 0)} low, {by.get('informational', 0)} informational."
    )
    lines += [""]
    if data.get("ai_summary"):
        lines += [
            "> **AI-generated summary** (verify against the evidence below):",
            "",
            data["ai_summary"],
            "",
        ]
    lines += [
        "### Scores",
        "",
        "| Asset | Type | Target | Score | Grade |",
        "|---|---|---|---|---|",
    ]
    for a in s["assets"]:
        score = "—" if a["score"] is None else str(a["score"])
        lines.append(f"| {a['name']} | {a['type']} | {a['target']} | {score} | {a['grade'] or ''} |")
    lines += ["", "## Findings", ""]
    if not data["findings"]:
        lines.append("No findings. Great job!")
    for f in data["findings"]:
        lines += [
            f"### [{f['severity'].upper()}] {f['title']}",
            "",
            f"- **Asset:** {f['asset']}",
            f"- **Check:** `{f['check_id']}`",
            f"- **Confidence:** {f['confidence']}",
            f"- **Status:** {f['status']}",
            f"- **Detected:** {f['detected_at']}",
            f"- **Observed:** {f['observed'] or '—'}",
            "",
            f["description"],
            "",
        ]
        if f["remediation"]:
            lines += [f"**Remediation:** {f['remediation']}", ""]
        if f["references"]:
            lines += ["**References:**", "", *[f"- {r}" for r in f["references"]], ""]
    lines += ["## Scans", ""]
    for sc in data["scans"]:
        cov = f"{int(sc['coverage'] * 100)}%" if sc["coverage"] is not None else "—"
        lines += [
            f"### {sc['asset']} — {sc['type']} scan ({sc['status']})",
            "",
            f"Score: **{sc['score'] if sc['score'] is not None else '—'}** ({sc['grade'] or ''}) · Coverage: {cov} · Scoring policy: {sc['scoring_version']}",
            "",
            "| Check | Status | Severity | Observed |",
            "|---|---|---|---|",
        ]
        for c in sc["checks"]:
            sev = c.get("severity") or "—"
            lines.append(
                f"| `{c['check_id']}` | {c['status']} | {sev} | {(c.get('observed') or '').replace('|', '\\|')[:160]} |"
            )
        lines.append("")
    lines += [
        "---",
        "",
        "Scores are computed by CyberGuardian's deterministic rules engine; AI models never influence them.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------- html


def render_html(data: dict[str, Any]) -> str:
    e = html.escape
    by = data["summary"]["by_severity"]
    sev_badges = "".join(f'<span class="sev sev-{k}">{e(k)} {v}</span>' for k, v in by.items())
    finding_cards = []
    for f in data["findings"]:
        refs = "".join(f'<li><a href="{e(r)}">{e(r)}</a></li>' for r in f["references"])
        finding_cards.append(
            f"""<article class="finding sev-border-{f["severity"]}">
  <header><span class="sev sev-{f["severity"]}">{e(f["severity"])}</span><h3>{e(f["title"])}</h3><span class="muted">{e(f["asset"])} · <code>{e(f["check_id"])}</code></span></header>
  <p>{e(f["description"])}</p>
  <dl><dt>Observed</dt><dd>{e(f["observed"] or "—")}</dd><dt>Confidence</dt><dd>{e(f["confidence"])}</dd><dt>Status</dt><dd>{e(f["status"])}</dd><dt>Remediation</dt><dd>{e(f["remediation"] or "See check documentation")}</dd></dl>
  {f'<ul class="refs">{refs}</ul>' if refs else ""}
</article>"""
        )
    scan_sections = []
    for sc in data["scans"]:
        rows = "".join(
            f"<tr class='st-{e(c['status'])}'><td><code>{e(c['check_id'])}</code></td><td>{e(c['status'])}</td><td>{e(str(c.get('severity') or '—'))}</td><td>{e((c.get('observed') or '')[:200])}</td></tr>"
            for c in sc["checks"]
        )
        scan_sections.append(
            f"<h3>{e(sc['asset'])} <small>{e(sc['type'])} · {e(sc['status'])} · score {sc['score'] if sc['score'] is not None else '—'}</small></h3><table><thead><tr><th>Check</th><th>Status</th><th>Severity</th><th>Observed</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    asset_rows = "".join(
        f"<tr><td>{e(a['name'])}</td><td>{e(a['type'])}</td><td>{e(a['target'])}</td><td>{a['score'] if a['score'] is not None else '—'}</td><td>{e(a['grade'] or '')}</td></tr>"
        for a in data["summary"]["assets"]
    )
    ai = (
        f"<section class='ai'><h2>AI-generated summary</h2><p class='muted'>Generated by a language model; verify against the evidence below.</p><p>{e(data['ai_summary'])}</p></section>"
        if data.get("ai_summary")
        else ""
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(data["title"])}</title>
<style>
:root{{color-scheme:light dark;--bg:#f6f7fb;--card:#fff;--text:#0f172a;--muted:#64748b;--line:#e2e8f0;--critical:#b91c1c;--high:#ea580c;--medium:#d97706;--low:#2563eb;--informational:#64748b}}
@media (prefers-color-scheme:dark){{:root{{--bg:#070b16;--card:#0f172a;--text:#e2e8f0;--muted:#94a3b8;--line:#1e293b}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
main{{max-width:1000px;margin:0 auto;padding:32px 20px 64px}}h1{{margin:0 0 4px;font-size:28px}}h2{{margin-top:36px;border-top:1px solid var(--line);padding-top:20px}}h3{{margin:24px 0 8px}}h3 small{{color:var(--muted);font-weight:500;font-size:13px;margin-left:8px}}
.muted{{color:var(--muted)}}.badges{{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0 24px}}.sev{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:#fff}}
.sev-critical{{background:var(--critical)}}.sev-high{{background:var(--high)}}.sev-medium{{background:var(--medium)}}.sev-low{{background:var(--low)}}.sev-informational{{background:var(--informational)}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:13px}}th,td{{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}th{{background:rgba(100,116,139,.08);font-weight:600}}
.finding{{background:var(--card);border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:16px 18px;margin:12px 0}}.finding header{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}.finding h3{{margin:0;font-size:16px}}
.sev-border-critical{{border-left-color:var(--critical)}}.sev-border-high{{border-left-color:var(--high)}}.sev-border-medium{{border-left-color:var(--medium)}}.sev-border-low{{border-left-color:var(--low)}}.sev-border-informational{{border-left-color:var(--informational)}}
dl{{display:grid;grid-template-columns:120px 1fr;gap:4px 12px;margin:10px 0 0}}dt{{color:var(--muted)}}dd{{margin:0}}.refs{{padding-left:18px;font-size:13px}}.refs a{{color:var(--low);word-break:break-all}}
.ai{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px}}code{{font-size:12px;background:rgba(100,116,139,.12);padding:1px 5px;border-radius:4px}}
.st-fail td:nth-child(2){{color:var(--critical);font-weight:600}}.st-warning td:nth-child(2){{color:var(--medium);font-weight:600}}.st-pass td:nth-child(2){{color:#16a34a;font-weight:600}}
footer{{margin-top:48px;color:var(--muted);font-size:12px}}
</style></head><body><main>
<h1>{e(data["title"])}</h1><p class="muted">{e(data.get("subtitle") or "")} · Generated {e(data["generated_at"])}</p>
<h2>Summary</h2><p>{data["summary"]["scans"]} scan(s) · {len(data["summary"]["assets"])} asset(s) · {data["summary"]["findings"]} finding(s)</p><div class="badges">{sev_badges}</div>
<table><thead><tr><th>Asset</th><th>Type</th><th>Target</th><th>Score</th><th>Grade</th></tr></thead><tbody>{asset_rows}</tbody></table>
{ai}
<h2>Findings</h2>{"".join(finding_cards) or "<p>No findings. Great job!</p>"}
<h2>Scan details</h2>{"".join(scan_sections)}
<footer>CyberGuardian security report · Scores computed by the deterministic rules engine (policy {e(str(data["scans"][0]["scoring_version"] or "—") if data["scans"] else "—")}); AI models never influence scores. {"" if data.get("ai_summary") else "No AI summary included."}</footer>
</main></body></html>"""


# --------------------------------------------------------------------- json


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def render_report(data: dict[str, Any], formats: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for fmt in formats:
        if fmt == "markdown":
            out["markdown"] = render_markdown(data)
        elif fmt == "html":
            out["html"] = render_html(data)
        elif fmt == "json":
            out["json"] = render_json(data)
    return out


def make_report(
    scans: list[Scan],
    findings: list[Finding],
    assets: list[Asset],
    *,
    title: str,
    formats: list[str],
    subtitle: str = "",
    ai_summary: str | None = None,
    demo: bool = False,
) -> Report:
    data = build_report_data(scans, findings, assets, title=title, subtitle=subtitle, ai_summary=ai_summary)
    content = render_report(data, formats)
    return Report(
        title=title,
        subtitle=subtitle,
        scan_ids=[s.id for s in scans],
        formats=formats,
        content=content,
        ai_summary_included=ai_summary is not None,
        ai_summary=ai_summary,
        demo=demo,
    )


__all__ = [
    "build_report_data",
    "make_report",
    "render_html",
    "render_json",
    "render_markdown",
    "render_report",
]
