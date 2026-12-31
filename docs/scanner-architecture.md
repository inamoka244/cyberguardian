# Scanner architecture

A *check* is a single, deterministic, documented test — for example `web.headers.hsts` or
`win.bitlocker.os_volume`. Checks are declared once in the rules catalogue, executed by a scanner
or collector, scored by the rules engine and rendered by the interface. Adding a check never
requires touching the API or the web app.

## Anatomy of a check

```python
register(CheckRef(
    id="web.headers.hsts",
    scanner="website",
    title="HTTP Strict Transport Security (HSTS)",
    category="headers",
    severity_on_fail=Severity.HIGH,
    description="…",
    remediation=RemediationAdvice(summary="…", action_id=None, manual_steps=[…]),
    references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
))
```

| Field | Meaning |
|---|---|
| `id` | Stable identifier `<area>.<group>.<name>`. Findings and reports refer to it. |
| `scanner` | `website`, `github` or `windows`. Determines which executor runs it. |
| `category` | Grouping used for per-category score caps. |
| `severity_on_fail` | Severity recorded when the check fails. Warnings are downgraded one level unless `severity_on_warning` is set. |
| `remediation` | Human-written guidance; `action_id` links to an allow-listed automated action when one exists. |
| `references` | Public documentation (vendor docs, OWASP, NIST CSF). |
| `extended` | Website checks that only run for assets with verified domain ownership. |
| `requires_admin` | Windows checks that need an elevated collector; reported as `NOT_SUPPORTED` otherwise. |

The complete list is generated into [check-catalog.md](check-catalog.md).

## Execution

| Scanner | Input | How it runs |
|---|---|---|
| `WebsiteScanner` | hostname | Resolves DNS, validates addresses with `TargetGuard`, performs HTTPS and HTTP requests through `SafeHttpClient`, parses TLS certificates with `cryptography`, reads headers and cookies, queries SPF / DKIM / DMARC / CAA, fetches `/.well-known/security.txt`. Extended checks add page content analysis and TLS probing. |
| `GitHubScanner` | `owner/repo` (+ optional token) | REST client with a redirect host allow-list and size caps; downloads the tarball into memory; parses 14 manifest formats; analyses workflows, code patterns and secrets; queries OSV.dev in batches; reads branch protection. |
| Windows collector | collector payload | `collect.ps1` reads settings through PowerShell cmdlets and registry keys into a sentinel-delimited JSON document; `evaluate()` in Python turns each section into results. Section errors are isolated: a failing section yields `ERROR` for its checks, never a crash. |

## Statuses

| Status | When |
|---|---|
| `PASS` | The check ran and the configuration is as recommended. |
| `FAIL` | The check ran and found the problem. |
| `WARNING` | The check found a weaker-than-recommended but not directly exploitable condition. |
| `UNKNOWN` | The check ran but could not determine the answer (for example a value the collector could not read). |
| `NOT_SUPPORTED` | The check does not apply to this target or edition, or needs an elevated collector. |
| `ERROR` | The check could not execute (collector section failed, upstream error). |

Only `FAIL` and `WARNING` produce findings. `ERROR` and `UNKNOWN` reduce coverage, which lowers the
score's confidence and is shown explicitly.

## Severity and confidence

Severity is assigned by the rules engine from the catalogue, not by the scanner or by AI.
Confidence (`high`, `medium`, `low`) describes how certain the evidence is — pattern-based secret
detection, for example, reports `medium`. They are stored separately and displayed separately so a
low-confidence critical finding is visibly different from a high-confidence one.

## Scoring

See the "Scoring policy" section of [architecture.md](architecture.md). The implementation is
`packages/core/src/cyberguardian/rules/scoring.py`; every rule has a unit test.

## Adding a check

1. Add a `CheckRef` to the matching catalogue file with references and remediation text.
2. Produce a `CheckResult` from the scanner or collector using `verdict()` so status-to-severity
   mapping stays consistent.
3. Regenerate the catalogue (`python scripts/gen_check_catalog.py`) and add a test with a fixed
   input payload in `tests/unit`.
4. If the check maps to an automated fix, reference an existing allow-listed action id — or add a
   new action under `remediation/actions.py` with snapshot, apply, verify and rollback scripts, and
   a policy test in `tests/security/test_remediation_policy.py`.
