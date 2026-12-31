# Testing

CyberGuardian is tested at every layer, and the test suite is explicit about what it does **not**
prove. This page lists each suite, how to run it, and the verified / not verified status at this
release.

## Suites

| Suite | Tool | Count | What it covers |
|---|---|---|---|
| Core library | pytest (`tests/unit`) | 178 | Contracts (strict models, UTC timestamps), rules catalogue and scoring policy, website scanner against a local HTTP server, GitHub scanner with fixture tarballs and mocked GitHub/OSV responses, secret rules, CVSS calculator, redaction, prompt-injection refusal, JSON parsing retries, report rendering, storage conformance (JSON, SQLite; PostgreSQL with a DSN) |
| Security | pytest (`tests/security`) | 149 | `TargetGuard`: loopback/private/link-local/multicast/reserved/metadata ranges for IPv4 and IPv6, IPv4-mapped, 6to4 and Teredo literals, DNS rebinding scenarios, redirect revalidation, port allow-list, URL credential rejection; `SafeHttpClient`: pinned connections, size limits, timeouts, header injection filtering, per-host throttling; remediation policy: opt-in, risk ceiling, hash binding, single-use approvals, denied actions |
| Agent | pytest (`tests/agent`) | 25 | Collector payload evaluation (every Windows check, lifecycle tables, error isolation), agent runtime with a mocked command runner and transport: pairing, signed requests, nonce handling, task dispatch, allow-list enforcement, administrator checks, CLI import and help |
| API | pytest (`tests/api`) | 26 | Every route with an in-memory client: auth required, origin checks, rate limits, body limits, asset validation and blocked targets, scan lifecycle and superseding of findings, verification flow, remediation preview → approval → job → rollback with policy denials, replay protection (409), AI routes with a stub provider, reports and downloads, CSV formula-injection protection, dashboard aggregation |
| Web unit | vitest | 47 | Formatting helpers, proxy client error handling, add-asset form validation (local targets refused before any request), UI primitives (busy state, accessible names, confirm dialogs, toasts), scan button, login helpers (session signing, tampering, expiry, constant-time password check, throttling) |
| Web end-to-end | Playwright | 25 | Real stack: demo-seeded API + production build. Navigation and landmarks, clean pages (no `undefined`/`NaN`), demo labelling, add website, SSRF refusal in the form, scan list/detail with evidence, status filter, missing scan, findings filters, demo rows read-only, status update on a **live** scan, CSV export, remediation allow-list and approval gating, settings, assistant without provider, report generation and download, login gate (redirect, 401, wrong password, rate limit) |

Totals at this release: **378 Python tests passing** (2 skipped without external services),
**24 storage tests against a live PostgreSQL server**, **47 web unit tests**, **25 end-to-end
tests**.

## Running

```bash
uv run pytest -q                                        # everything (network tests included)
uv run pytest -q -m "not network"                       # offline only
CYBERGUARDIAN_TEST_POSTGRES_DSN=postgresql://… uv run pytest -q tests/unit/test_storage.py
cd apps/web && npm test                                 # vitest
cd apps/web && npm run build && npm run test:e2e        # Playwright (starts API + web itself)
```

Network-marked tests (marked `network`) call example.com, OSV.dev and the GitHub API. They skip
with an explanatory reason when a rate limit or connectivity problem is detected, never fail for
that reason alone.

The end-to-end suite starts the API in demo mode and the production Next.js build on separate
ports (`3100` / `8791`), signs in once in a global setup and stores the session for all tests. Set
`PLAYWRIGHT_SKIP_SERVERS=1` and `PLAYWRIGHT_BASE_URL` to run it against an existing instance.

## What the tests prove

- Scoring is deterministic and documented; the same results always produce the same score.
- SSRF protection blocks every address class we know how to express, including tunnelled IPv6
  forms, and the HTTP client cannot be steered to an unvalidated address.
- Remediation cannot run without the server policy, the device opt-in and an approval bound to the
  exact previewed change; denied actions stay denied.
- Agent requests cannot be forged or replayed; nonces are single-use.
- The AI layer never produces findings, validates citations and refuses instruction-override
  attempts in evidence.
- The web app never sends the API token to the browser, refuses local targets in the form before
  any network call, and keeps hosted deployments behind a rate-limited login.
- All three storage backends behave identically for every operation the API uses.

## What the tests do not prove

| Area | Status | Why | How to close the gap |
|---|---|---|---|
| Windows agent on a real Windows device | **Not verified** | Development and CI run on Linux; PowerShell collector and action scripts are exercised through mocked execution | Run `cyberguardian-agent doctor` and `scan-local` on Windows 10/11, pair with a server, run an audit and one remediation + rollback; report results in an issue |
| Live AI inference | **Not verified** | Providers are tested against local mock servers; no model was contacted | Configure Ollama or a cloud key and use **Test connection** and the assistant |
| Container images | **Built in CI, not run by maintainers** | Docker is not available in the development environment; the dependency steps were validated with a fresh `uv sync` | `docker compose up --build` and open the web app |
| Behaviour under adversarial traffic at scale | **Not tested** | Rate limits and throttles are unit-tested only | Load-test a staging instance |
| Accessibility conformance | **Partially** | Semantic landmarks, labels, roles and focusable controls are tested; no WCAG audit was performed | Run axe-core and keyboard-only passes |

## Reporting test results honestly

When you run tests on real hardware, please include the exact command, the version
(`cyberguardian-agent --version` / `cyberguardian-api --check-config`), the operating system and
the raw output. Mock-based results must never be presented as proof of live behaviour.
