# API reference

CyberGuardian exposes a versioned REST API (`/api/v1`) served by the FastAPI backend, plus an
interactive OpenAPI document at `/api/docs` when the server is running. This page is generated
from the application (`python scripts/gen_api_reference.py`) and lists every operation.

## Authentication

| Caller | Scheme |
|---|---|
| Web UI / scripts | `Authorization: Bearer <token>`. The token is printed on first start and stored in `<data_dir>/api_token` (mode 0600), or set with `CYBERGUARDIAN_API_TOKEN`. |
| Windows agent | Pairing issues a per-device secret. Every request is signed with HMAC-SHA256 over `device_id\ntimestamp\nnonce\nmethod\npath\nsha256(body)` and sent in headers `X-CG-Device`, `X-CG-Timestamp`, `X-CG-Nonce`, `X-CG-Signature`. Timestamps must be within ±120 s and nonces are single-use. |

`GET /api/v1/health` is the only unauthenticated endpoint. Requests with an `Origin` header must
come from an allowed origin, bodies are size-limited and every route is rate limited
(`Retry-After` is returned with `429`). Responses carry `X-Content-Type-Options: nosniff`,
a strict `Content-Security-Policy` and a `Referrer-Policy`.

## Status codes

| Code | Meaning |
|---|---|
| 200 / 201 / 202 | Success; 201 = created, 202 = accepted for background processing (scans, remediation jobs). |
| 400 / 404 / 409 / 413 / 422 | Invalid request, not found, conflict (duplicate asset, expired or mismatched approval, replayed nonce), body too large, validation error. |
| 401 / 403 | Missing or bad credentials / policy denial (blocked target, remediation refused). |
| 429 | Rate limited. |
| 503 | Upstream dependency unavailable (AI provider, GitHub). |

Errors use `{"detail": "<message>"}` and, for validation, `"errors": [{"field", "message"}]`.

## Operations

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/agent/heartbeat` | Agent Heartbeat |
| POST | `/api/v1/agent/pair` | Agent Pair |
| GET | `/api/v1/agent/tasks` | Agent Tasks |
| POST | `/api/v1/agent/tasks/{task_id}/result` | Agent Task Result |
| POST | `/api/v1/ai/chat` | Ai Chat |
| GET | `/api/v1/ai/conversations` | Ai Conversations |
| POST | `/api/v1/ai/conversations` | Ai Conversation Create |
| GET | `/api/v1/ai/conversations/{conversation_id}` | Ai Conversation Get |
| DELETE | `/api/v1/ai/conversations/{conversation_id}` | Ai Conversation Delete |
| POST | `/api/v1/ai/prioritize` | Ai Prioritize |
| GET | `/api/v1/ai/providers` | Ai Providers |
| POST | `/api/v1/ai/summarize` | Ai Summarize |
| POST | `/api/v1/ai/test` | Ai Test |
| GET | `/api/v1/assets` | List Assets |
| POST | `/api/v1/assets` | Create Asset |
| GET | `/api/v1/assets/{asset_id}` | Get Asset |
| DELETE | `/api/v1/assets/{asset_id}` | Delete Asset |
| POST | `/api/v1/assets/{asset_id}/check-verification` | Check Verification |
| POST | `/api/v1/assets/{asset_id}/verify-domain` | Start Verification |
| GET | `/api/v1/dashboard` | Dashboard Endpoint |
| GET | `/api/v1/devices` | List Devices |
| GET | `/api/v1/devices/{device_id}` | Get Device |
| PATCH | `/api/v1/devices/{device_id}` | Update Device |
| DELETE | `/api/v1/devices/{device_id}` | Delete Device |
| POST | `/api/v1/devices/{device_id}/forget` | Forget Device |
| GET | `/api/v1/findings` | List Findings |
| GET | `/api/v1/findings/export` | Export Findings |
| GET | `/api/v1/findings/{finding_id}` | Get Finding |
| PATCH | `/api/v1/findings/{finding_id}` | Update Finding |
| GET | `/api/v1/health` | Liveness probe (public) |
| GET | `/api/v1/pairings` | List Pairings |
| POST | `/api/v1/pairings` | Create Pairing |
| DELETE | `/api/v1/pairings/{pairing_id}` | Delete Pairing |
| GET | `/api/v1/remediation/actions` | Remediation Actions |
| POST | `/api/v1/remediation/approvals` | Remediation Approve |
| POST | `/api/v1/remediation/jobs` | Remediation Create Job |
| GET | `/api/v1/remediation/jobs` | Remediation Jobs |
| GET | `/api/v1/remediation/jobs/{job_id}` | Remediation Job |
| POST | `/api/v1/remediation/jobs/{job_id}/rollback` | Remediation Rollback |
| GET | `/api/v1/remediation/jobs/{job_id}/rollback/preview` | Remediation Rollback Preview |
| POST | `/api/v1/remediation/preview` | Remediation Preview |
| GET | `/api/v1/reports` | List Reports |
| POST | `/api/v1/reports` | Create Report |
| GET | `/api/v1/reports/{report_id}` | Get Report |
| DELETE | `/api/v1/reports/{report_id}` | Delete Report |
| GET | `/api/v1/reports/{report_id}/download` | Download Report |
| POST | `/api/v1/scans` | Create Scan |
| GET | `/api/v1/scans` | List Scans |
| GET | `/api/v1/scans/export` | Export Scans |
| GET | `/api/v1/scans/{scan_id}` | Get Scan |
| DELETE | `/api/v1/scans/{scan_id}` | Delete Scan |
| GET | `/api/v1/scans/{scan_id}/compare/{other_id}` | Compare Scans |
| GET | `/api/v1/scans/{scan_id}/findings` | Scan Findings |
| GET | `/api/v1/settings` | Get Settings |
| PUT | `/api/v1/settings/ai` | Update Ai Settings |
| PUT | `/api/v1/settings/remediation` | Update Remediation Settings |
| GET | `/api/v1/system/status` | System Status |
