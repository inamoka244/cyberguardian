# Changelog

All notable changes to CyberGuardian are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-31

Initial release.

### Added

- Rules engine with 80 documented checks (26 website, 24 GitHub, 30 Windows), deterministic scoring
  policy 1.0.0 and grades A–F.
- Website scanner with strict SSRF protection (`TargetGuard`, pinned `SafeHttpClient`), TLS and
  certificate checks, security headers, cookies, SPF/DKIM/DMARC/CAA, `security.txt`, and
  owner-verified extended checks.
- GitHub repository audit: 14 manifest formats, OSV.dev vulnerability lookup with CVSS scoring,
  secret detection with redacted previews, workflow security, branch protection, code patterns.
- Windows read-only collector (`collect.ps1`) and evaluator with per-check PASS / FAIL / WARNING /
  UNKNOWN / NOT_SUPPORTED / ERROR statuses.
- FastAPI backend (`/api/v1`): bearer authentication, origin checks, rate limits, body limits,
  security headers, scan orchestration, findings workflow, domain verification, remediation
  preview → approval → job → rollback, AI routes, reports, settings, dashboard.
- Agent protocol v1: single-use pairing codes, HMAC-signed requests with timestamps and nonces,
  replay protection, outbound-only Windows agent with DPAPI credential store.
- Remediation engine with five allow-listed actions (`win.enable_firewall_profiles`,
  `win.enable_uac`, `win.enable_rdp_nla`, `win.disable_smb1`, `win.enable_defender_realtime`),
  fixed PowerShell scripts, policy validation, single-use approvals and verified rollback.
- Provider-independent AI assistant (Ollama, OpenAI-compatible, Anthropic) with redaction,
  prompt-injection isolation and citation validation; optional AI summaries for reports.
- Storage backends: JSON files (default), SQLite and PostgreSQL, validated by one conformance suite.
- Next.js 16 web interface: dashboard, devices with pairing, websites, repositories, scans and scan
  detail with evidence, findings with filters and status workflow, remediation wizard, AI assistant,
  reports, settings, about; labelled demo mode; password login gate for hosted deployments.
- Reports in Markdown, HTML and JSON.
- CI workflows (frontend, backend with PostgreSQL, security scans, container builds, release
  validation) with pinned actions; Dependabot; Dockerfiles and Docker Compose; documentation set.

### Known limitations

- The Windows agent has not yet been verified on a real Windows device by the maintainers; the
  collector and action scripts are covered by tests with mocked execution.
- AI providers were tested against local mock servers only; no live model was contacted.
- Container images are built in CI but have not yet been run by the maintainers.
- Scans run inside the API process; multi-process deployments would need a dedicated worker.
