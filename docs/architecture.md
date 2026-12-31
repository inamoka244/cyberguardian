# Architecture

CyberGuardian is a **modular monolith**: one Python package for the domain, one FastAPI process
for the API, one Next.js process for the interface and a small Windows agent. Modules communicate
through typed contracts, not through a message bus, so the whole system can run on a laptop with no
external services while remaining separable later.

## Repository layout

```
cyberguardian/
├─ packages/core/                 cyberguardian-core (domain library)
│  └─ src/cyberguardian/
│     ├─ contracts/               Pydantic models: enums, checks, findings, assets, agent, remediation, reports
│     ├─ rules/                   Rules engine: catalogue of checks, scoring v1, verdict helpers
│     │  └─ catalog/              website.py · github.py · windows.py (one entry per check)
│     ├─ net/                     TargetGuard (SSRF policy) and SafeHttpClient (pinned connections)
│     ├─ scanners/                website.py · dns.py · github.py
│     ├─ github/                  client · manifests · secrets · workflows · code_patterns · osv · cvss
│     ├─ collectors/              evaluate.py (Windows payload → results) and collect.ps1
│     ├─ remediation/             allow-listed actions, policy evaluation, preview hashes
│     ├─ ai/                      redaction · prompt isolation · providers · service
│     ├─ storage/                 base protocol · json_store · sqlite_store · postgres_store
│     ├─ reports/                 Markdown / HTML / JSON rendering
│     └─ config/                  settings.py (env-driven, validated) · crypto.py (SecretBox)
├─ apps/api/                      cyberguardian-api (FastAPI)
│  └─ src/cyberguardian_api/      app · routers · services · auth · middleware · schemas · demo · cli
├─ apps/agent/                    cyberguardian-agent (Windows local agent)
│  └─ src/cyberguardian_agent/    runtime · cli
├─ apps/web/                      Next.js 16 application (App Router)
│  ├─ src/app/                    one route per page + /api proxy + /api/login
│  ├─ src/components/ui/          design system primitives
│  ├─ src/components/app/         feature components (client islands)
│  ├─ src/lib/                    api.ts (server client) · api-client.ts (browser proxy) · auth.ts
│  └─ tests/                      vitest unit/component tests and Playwright e2e tests
├─ tests/                         Python tests: unit · security · agent · api
├─ deploy/                        Dockerfiles
├─ docs/                          this documentation
└─ scripts/                       generators for the check catalogue and API reference
```

## Modules and responsibilities

| Module | Owns | Depends on |
|---|---|---|
| `contracts` | Every data shape and enum. Strict models (`extra="forbid"`), UTC-validated timestamps. | — |
| `rules` | The catalogue of 80 checks (id, title, severity on fail, remediation, references), scoring policy 1.0.0, verdict construction. | contracts |
| `net` | Whether a target may be connected to (`TargetGuard`) and the only HTTP client that performs connections (`SafeHttpClient`), which pins connections to validated IPs. | contracts |
| `scanners` | Execute checks for websites and repositories and return `CheckResult` lists. | net, rules, github |
| `collectors` | Interpret the Windows collector payload into results. | rules |
| `remediation` | The allow-list of actions, their fixed scripts, policy decisions, preview hashing. | contracts |
| `ai` | Provider adapters, redaction, prompt isolation, JSON parsing with one retry, citation validation. | contracts |
| `storage` | `StorageBackend` protocol with three interchangeable implementations. | contracts |
| `reports` | Render scans, findings and assets into documents. | contracts |
| `apps/api` | HTTP surface, authentication, rate limiting, background scan orchestration, pairing, remediation workflow, dashboard aggregation. | everything above |
| `apps/agent` | Outbound-only runtime on Windows: collect, sign requests, execute approved actions, DPAPI store. | core |
| `apps/web` | User interface. Server Components read from the API; the browser talks to a same-origin proxy. | API over HTTP |

## Data flow

1. **Create an asset** (`POST /api/v1/assets`). Website targets are normalised and refused immediately
   if they are local or private. Repositories are normalised to `owner/repo`.
2. **Start a scan** (`POST /api/v1/scans`). The API creates a `Scan` record with status `queued` and
   schedules a background task (semaphore-limited).
3. **Scan execution.** For websites the `WebsiteScanner` resolves the host, validates every address
   with `TargetGuard`, and connects only through `SafeHttpClient`. For repositories the
   `GitHubScanner` fetches the tree and small files through the REST client, parses manifests in
   memory, and queries OSV.dev in batches. For devices the API creates an `AgentTask` and waits for
   the agent to post results.
4. **Rules engine.** Results are converted into `Finding` records (one per failing or warning check)
   with evidence, severity and confidence, and `score_results` produces the scan summary.
5. **Storage.** Scans, findings and the updated asset are persisted through the storage backend.
6. **Presentation.** The dashboard aggregates the latest scan per asset; findings and the scan
   detail pages render evidence; reports render documents from stored records.

Remediation is a separate, explicit flow: preview (policy decision + proposed changes + hash) →
approval (single use, bound to the hash) → job → agent task → result → verification → optional
rollback job. See [agent-protocol.md](agent-protocol.md).

## Design decisions

- **Determinism before intelligence.** Scoring and severity live in the rules engine. AI is a
  reader of findings with no write path, so an AI failure or hallucination cannot change a score
  or trigger an action.
- **One HTTP client.** All outbound web requests go through `SafeHttpClient`; there is no second
  code path that could bypass SSRF validation.
- **Contracts at every boundary.** Agent payloads, API bodies and storage documents are validated
  by the same Pydantic models, so an unknown field is an error rather than a silent drop.
- **Storage as a protocol.** The JSON backend needs no database; SQLite and PostgreSQL are
  drop-in replacements validated by the same conformance tests.
- **Server-held secrets.** The API token, agent secrets and AI keys never reach the browser. The
  web app calls the API from the server and exposes only a same-origin proxy.

## Scoring policy 1.0.0

Each failing check subtracts points by severity (critical 40, high 25, medium 12, low 5,
informational 0); warnings count half, rounded up. Penalties are capped per category (35 for the
asset's core category, 25 for others) so that one broken area cannot dominate, results without a
category are uncapped, and the score is scaled by check coverage. Grades: A ≥ 90, B ≥ 75, C ≥ 60,
D ≥ 40, otherwise F. The exact implementation is in `packages/core/src/cyberguardian/rules/scoring.py`
and is covered by unit tests.
