<div align="center">

<img src="docs/screenshots/dashboard.png" alt="CyberGuardian dashboard showing a deterministic security score, open findings by severity and recommended actions" width="880">

**AI cybersecurity for everyone.** Open-source audits of Windows devices, websites and GitHub repositories, with safe and reversible remediation.

[Features](#features) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Security](#security-by-design) · [Documentation](#documentation) · [Verification status](#verification-status)

</div>

---

CyberGuardian tells you what is wrong, why it matters and how to fix it — using evidence, not guesses. It audits a Windows PC through a read-only local agent, scans public websites for configuration weaknesses, reviews GitHub repositories for vulnerable dependencies, leaked secrets and unsafe automation, and explains everything in plain language with an AI assistant that is deliberately kept away from the controls.

Every score and finding comes from a deterministic, documented rules engine. AI never invents findings, never assigns severity and cannot change a single setting.

| | |
|---|---|
| Licence | Apache-2.0 |
| Stack | Python 3.12 · FastAPI · Pydantic · Next.js 16 · React 19 · TypeScript |
| Storage | JSON files by default (no database), SQLite or PostgreSQL |
| Runs on | Linux, macOS, Windows (server) · Windows 10/11 (agent) |
| Model | Self-hosted. Data stays on your machine unless you enable a cloud AI provider. |

## Features

**Dashboard** — one deterministic security score per asset (0–100, A–F), coverage, open findings by severity and recommended actions ranked by impact. No synthetic numbers: an empty workspace shows "no scan yet", and demo data is labelled as such on every page.

![Scan detail with check results and evidence](docs/screenshots/scan-detail.png)

**Windows device audit** — a local agent collects ~30 settings read-only (Microsoft Defender, firewall profiles, BitLocker, UAC, Secure Boot, RDP and NLA, SMBv1, Windows Update, lifecycle status, screen lock, and more) and reports PASS / FAIL / WARNING / UNKNOWN / NOT_SUPPORTED / ERROR per check. Unknown is reported honestly when a setting cannot be read.

**Website scan** — TLS configuration and certificate chain, HTTP redirect to HTTPS, security headers (CSP, HSTS, frame options, referrer policy, permissions policy, COOP/CORP), cookie flags, SPF / DKIM / DMARC, CAA, `security.txt`. Extended checks (exposed `.git`, mixed content, header consistency, deprecated TLS probing) run only after you prove you own the domain.

**GitHub repository audit** — 14 manifest and lockfile formats checked against OSV.dev with CVSS scoring, secret detection with redacted previews, unsafe GitHub Actions patterns (script injection, `pull_request_target` with checkout, unpinned actions, excessive permissions), branch protection, security documentation and risky code patterns. Needs only read-only access.

**Findings** — every finding carries its asset, scanner, check id, evidence, severity, confidence, remediation guidance and references. Severity (how bad) and confidence (how sure) are separate. Track status with notes: open, in progress, accepted risk, resolved, false positive.

**Safe remediation** — five allow-listed Windows actions (enable firewall profiles, enable UAC, require NLA for RDP, disable SMBv1, enable Defender real-time protection). Each job follows preview → explicit approval → fixed command sequence → verification → optional rollback. The AI cannot create actions, and anything outside the allow-list is denied.

**AI assistant** — explains findings, summarizes scans, prioritizes work and answers questions grounded in your evidence with citations. Works with a local Ollama model or any OpenAI-compatible / Anthropic API. Secrets are redacted before anything leaves the server, and scanned content is isolated so it cannot instruct the model.

**Reports** — Markdown, HTML and JSON documents from one or more scans, with an optional AI-written executive summary that is labelled as such.

| Websites | Findings |
|---|---|
| ![Websites page](docs/screenshots/websites.png) | ![Findings page](docs/screenshots/findings.png) |

| Remediation | Settings |
|---|---|
| ![Remediation page](docs/screenshots/remediation.png) | ![Settings page](docs/screenshots/settings.png) |

## Quick start

You need Python 3.12+, [uv](https://docs.astral.sh/uv/), Node.js 20.9+ (22 recommended) and npm.

```bash
git clone https://github.com/inamoka244/cyberguardian.git
cd cyberguardian
uv sync --frozen --all-packages          # Python workspace: core library, API, agent
cd apps/web && npm ci && cd ../..         # web interface
make dev                                  # API on http://127.0.0.1:8787, web app on http://localhost:3000
```

`make dev` starts the API with a labelled demo workspace so the interface has something to show. Remove `CYBERGUARDIAN_DEMO_MODE` (see `Makefile`) for an empty start. Open <http://localhost:3000>, add a website or repository and run a scan.

### Windows (PowerShell, no `make`)

Windows has no `make`, and the web app must run in a **separate terminal** from the API. Two gotchas bite almost everyone the first time: PowerShell blocks `npm.ps1` scripts by default, and port `8787` can be unavailable on some machines — use `8790` and point the web app at it.

Install the tools once (then close and reopen PowerShell so `PATH` refreshes):

```powershell
winget install --id Git.Git -e
winget install --id Python.Python.3.12 -e
winget install --id OpenJS.NodeJS.LTS -e
winget install --id astral-sh.uv -e
# Allow npm scripts for your user (or use npm.cmd below instead):
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force
```

Clone and install, then start **both** processes and keep both terminals open:

```powershell
cd $HOME
git clone https://github.com/inamoka244/cyberguardian.git
cd cyberguardian
uv sync --frozen --all-packages
cd apps/web; npm ci; cd ../..
```

Terminal 1 — API (demo workspace, port 8790):

```powershell
cd $HOME\cyberguardian
$env:CYBERGUARDIAN_DEMO_MODE="true"
uv run cyberguardian-api --host 127.0.0.1 --port 8790
```

Terminal 2 — web app (reads the API token the API wrote to `data\api_token`):

```powershell
cd $HOME\cyberguardian\apps\web
$env:CYBERGUARDIAN_API_TOKEN = (Get-Content "C:\Users\<you>\cyberguardian\data\api_token" -Raw).Trim()
$env:CYBERGUARDIAN_API_URL = "http://127.0.0.1:8790"
npm run dev        # or: npm.cmd run dev  (bypasses the .ps1 execution policy)
```

Open <http://localhost:3000> (hard-refresh with Ctrl+Shift+R if you see a stale error page). Verify the API independently with `curl.exe http://127.0.0.1:8790/api/v1/health` — expect `{"status":"ok",...}` and `LISTENING` in `netstat -ano | findstr 8790`. Note the API prints `listening on ...` *before* it binds, so trust `netstat`/health, not the banner. To stop, press the real Ctrl+C key in each terminal (do not type it as a command).

To audit your own Windows PC:

```powershell
# On the Windows device (PowerShell)
pip install cyberguardian-agent
# In the web interface: Devices → "Pair a device" → copy the generated command, then run it in PowerShell
cyberguardian-agent pair --server http://<server>:8790 --pairing-id <id> --pairing-code <code>
cyberguardian-agent run
```

Containers, production settings, PostgreSQL, Ollama and backups: see [docs/installation.md](docs/installation.md) and [docs/deployment.md](docs/deployment.md).

## How it works

```
┌──────────────────────────── Browser ────────────────────────────┐
│  Next.js 16 app (React 19, TypeScript, Tailwind 4)              │
│  Server Components call the API; a same-origin proxy adds the   │
│  bearer token on the server. The token never reaches the browser.│
└──────────────────────────────┬───────────────────────────────────┘
                               │ HTTP (bearer token)
┌──────────────────────────────▼───────────────────────────────────┐
│  FastAPI  ·  /api/v1  ·  Pydantic contracts  ·  structured logs │
│  auth · origin checks · body limits · rate limits · CORS/CSRF    │
│  ┌────────────┐ ┌─────────────┐ ┌──────────────┐ ┌────────────┐ │
│  │ Website     │ │ GitHub      │ │ Rules engine │ │ Remediation│ │
│  │ scanner     │ │ audit       │ │ 80 checks    │ │ policy     │ │
│  │ + SSRF guard│ │ + OSV/secrets│ │ + scoring v1 │ │ + approvals│ │
│  └────────────┘ └─────────────┘ └──────────────┘ └────────────┘ │
│  ┌────────────────────┐  ┌──────────────┐  ┌──────────────────┐ │
│  │ AI service         │  │ Storage      │  │ Windows agent    │ │
│  │ redaction · isolation│ │ JSON/SQLite/ │  │ protocol (HMAC,  │ │
│  │ Ollama/OpenAI/Anthropic│ │ PostgreSQL   │  │ nonces, replay) │ │
│  └────────────────────┘  └──────────────┘  └──────────────────┘ │
└──────────────────────────────┬───────────────────────────────────┘
                               │ outbound-only, signed requests
┌──────────────────────────────▼───────────────────────────────────┐
│  cyberguardian-agent on Windows: read-only collection (collect.ps1)│
│  allow-listed actions only · DPAPI-protected credentials          │
└──────────────────────────────────────────────────────────────────┘
```

Scanners produce `CheckResult` objects; the rules engine turns them into findings with evidence and computes the score; the API stores everything through a storage backend; the web app renders it. The AI service reads findings to explain them and has no write path. Details: [docs/architecture.md](docs/architecture.md).

## Security by design

- **Strict SSRF protection** for website scans: loopback, private, link-local, multicast, reserved, unspecified and cloud-metadata ranges are refused for IPv4 and IPv6 (including IPv4-mapped, 6to4 and Teredo forms), DNS answers are validated and pinned to the connection, every redirect hop is re-validated, ports are restricted to an allow-list, and requests have timeouts and size caps.
- **No AI-generated commands.** Remediation executes fixed, reviewed PowerShell sequences only, after a server-side preview and a single-use approval bound to that preview.
- **Agent protocol**: pairing codes are single-use and expire; every agent request is HMAC-signed with a timestamp and a single-use nonce; credentials are encrypted at rest on both ends.
- **AI hygiene**: redaction of tokens, keys, IP addresses and paths; prompt-injection isolation of scanned content; citation validation; budgets and refusal to answer outside evidence.
- **Hosted deployments are authenticated**: bearer-token API, optional password login for the web interface with rate limiting, origin checks, security headers and CSV formula-injection protection.

Threat model and residual risks: [docs/threat-model.md](docs/threat-model.md) · [docs/security-model.md](docs/security-model.md).

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | Development setup, Windows agent, Ollama, Docker Compose, upgrade, backup and uninstall |
| [Architecture](docs/architecture.md) | Modular monolith, modules, data flow, repository layout |
| [Scanner architecture](docs/scanner-architecture.md) | How checks are defined, executed and scored |
| [Check catalogue](docs/check-catalog.md) | All 80 checks with severity, category and references (generated) |
| [Threat model](docs/threat-model.md) | Assets, adversaries, mitigations, residual risks |
| [Security model](docs/security-model.md) | Authentication, authorization, SSRF guard, redaction, rate limits |
| [Agent protocol](docs/agent-protocol.md) | Pairing, signed requests, task delivery, remediation execution |
| [AI providers](docs/ai-providers.md) | Ollama, OpenAI-compatible and Anthropic adapters; what is and is not sent |
| [Storage](docs/storage.md) | JSON, SQLite and PostgreSQL backends, schema and migration |
| [API reference](docs/api-reference.md) | Every endpoint (generated from the OpenAPI schema) |
| [Deployment](docs/deployment.md) | Production configuration, reverse proxy, containers, hardening |
| [Development](docs/development.md) | Conventions, adding a check or an action, code quality gates |
| [Testing](docs/testing.md) | Test suites, how to run them, what is and is not covered |
| [Privacy](docs/privacy.md) | What data is collected, where it lives, when it leaves your machine |

## Verification status

CyberGuardian distinguishes what has been verified from what has not. Status at this release:

| Area | Status |
|---|---|
| Core library (contracts, rules, scoring, scanners, SSRF guard, safe HTTP client, remediation policy, redaction, storage) | ✅ 378 automated tests, including live DNS/OSV/website scans and conformance tests against JSON, SQLite and a real PostgreSQL server |
| API and agent runtime | ✅ Tested with an in-memory test client and mocked transport; signed protocol, replay protection, pairing, remediation approval flow |
| Web interface | ✅ Lint, strict TypeScript, 47 unit/component tests and 25 Playwright end-to-end tests against the real stack (demo-seeded API + production build), including a live scan and a report download |
| Code quality | ✅ ruff (lint + format), mypy `--strict` on all 64 source files, bandit, pip-audit, npm audit, gitleaks and CodeQL in CI |
| Windows agent on a real Windows device | ⚠️ Not verified in this environment (developed on Linux). The PowerShell collector and action scripts are covered by unit tests with mocked execution; run `cyberguardian-agent doctor` on a Windows machine and report issues. |
| Live AI inference (Ollama, OpenAI-compatible, Anthropic) | ⚠️ Adapters tested against local mock servers only; no live model was contacted during development. |
| Container images | ⚠️ Build steps were validated with a fresh `uv sync` in this environment; the Dockerfiles are built by CI on every push but have not been run by the maintainers yet. |

See [docs/testing.md](docs/testing.md) for the exact scope of each suite.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## Licence

[Apache-2.0](LICENSE)
