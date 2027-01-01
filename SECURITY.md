# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (main) | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting on this repository (**Security → Report a
vulnerability**), or if that is unavailable, email the maintainers listed in the repository
profile. Include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- the version (`cyberguardian-agent --version`, `GET /api/v1/system/status`),
- whether you have already disclosed it elsewhere.

You will receive an acknowledgement within **7 days** and a fix or a mitigation plan within **30
days** for confirmed issues. Coordinated disclosure is appreciated; please wait for a fix to be
released before publishing details.

## Scope

CyberGuardian handles security configuration data, API tokens and (optionally) cloud AI keys, and
it connects to user-supplied websites. Reports that are especially welcome:

- SSRF bypasses in the website scanner (`TargetGuard` / `SafeHttpClient`),
- authentication or authorization weaknesses in the API or the web login,
- agent protocol weaknesses (signature forgery, replay, pairing abuse),
- ways to make the remediation engine run anything outside the allow-list or without a valid
  approval,
- prompt-injection paths that make the assistant leak redacted data or fabricate findings,
- secrets exposure in logs, exports or reports.

Out of scope: a host that is already compromised, the operator's own credentials, vulnerabilities
in assessed third-party systems (report those to their owners), and issues in upstream
dependencies (report to the maintainer of the dependency; we track fixes through Dependabot and
audits).

## Hardening commitments

- Security fixes ship as patch releases and are listed in [CHANGELOG.md](CHANGELOG.md).
- Dependencies are locked and audited in CI (`pip-audit`, `npm audit`, Dependabot); GitHub Actions
  are pinned to commit SHAs with minimal permissions; secret scanning (gitleaks) and CodeQL run on
  every pull request.
- Security-relevant behaviour — SSRF protection, remediation policy, agent authentication, redaction
  and prompt-injection handling — has dedicated test suites in `tests/security`, `tests/agent` and
  `tests/api`. See [docs/testing.md](docs/testing.md) for what is and is not covered.

## Design references

[docs/security-model.md](docs/security-model.md) · [docs/threat-model.md](docs/threat-model.md) ·
[docs/agent-protocol.md](docs/agent-protocol.md)
