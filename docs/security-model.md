# Security model

This document describes how CyberGuardian authenticates callers, protects the host it runs on and
limits what any component — including the AI — can do. The reasoning behind these choices and the
remaining risks are in [threat-model.md](threat-model.md).

## Trust boundaries

```
Browser ──(same-origin, session cookie if a password is set)──▶ Next.js server ──(bearer token)──▶ FastAPI
Windows agent ──(HMAC-signed requests, outbound only)────────────────────────────────────────────▶ FastAPI
FastAPI ──(SafeHttpClient only)──▶ assessed websites          FastAPI ──(redacted JSON)──▶ AI provider (optional)
```

The Next.js server and the FastAPI process share a trust domain (one host, one token). The browser
is never trusted with the token. The agent is trusted only for the device it paired. Scanned
systems and AI providers are untrusted.

## Authentication and authorization

| Caller | Mechanism | Notes |
|---|---|---|
| API clients | `Authorization: Bearer <token>` | Token generated on first start (`<data_dir>/api_token`, mode 0600) or supplied with `CYBERGUARDIAN_API_TOKEN`. Required in production. |
| Browser | Session cookie `cg_session` | Only when `CYBERGUARDIAN_WEB_PASSWORD` is set. Value is `<expiry>.<HMAC-SHA256>` keyed from the API token; HttpOnly, SameSite=Lax, Secure behind TLS, 12 hours. Login is rate limited (5 failures / 15 min / IP). |
| Windows agent | Per-device secret from pairing | See [agent-protocol.md](agent-protocol.md). |
| Public | `GET /api/v1/health` only | Returns status and version, nothing else. |

Authorization is role-less: anyone authenticated may do everything, except that remediation is
gated by policy (below) and demo records cannot be edited from the UI.

## Request hardening

- **Origin check**: requests carrying an `Origin` header must match the configured origins
  (`CYBERGUARDIAN_CORS_ORIGINS` (comma-separated)); this blocks cross-site use of the API from a browser.
- **Body limit**: requests over `CYBERGUARDIAN_MAX_REQUEST_BYTES` are rejected with 413.
- **Rate limits**: token buckets per client — default 300/min, AI routes 20/min, scan creation
  10/min (`CYBERGUARDIAN_RATELIMIT__*`). `429` responses include `Retry-After`.
- **Security headers** on every API response: `Content-Security-Policy: default-src 'none';
  frame-ancestors 'none'` (the API returns JSON only), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`.
- **Request ids**: every response carries `X-Request-Id`; logs are structured JSON with the id.
- **Input validation**: strict Pydantic models (`extra="forbid"`), length limits on every string,
  enum validation on query parameters, UTC-aware timestamps.
- **CSV export**: cells beginning with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'`.
- **Production guard**: `CYBERGUARDIAN_ENVIRONMENT=production` refuses to start with the JSON
  storage backend (single-process only) and refuses to bind to all interfaces without a token.

## SSRF protection (`TargetGuard` + `SafeHttpClient`)

Website scans connect to user-supplied hostnames, which is the classic SSRF vector. The guard
is the only path to a socket:

1. Parse the URL; refuse non-http(s) schemes, embedded credentials, non-standard ports outside the
   allow-list, and hostnames that are IP literals in refused ranges.
2. Resolve DNS; **every** answer (A and AAAA) must pass `blocked_reason`: unspecified, loopback,
   link-local, multicast, reserved, private, non-global — including IPv4-mapped, 6to4 and Teredo
   IPv6 forms — plus the cloud metadata addresses `169.254.169.254` and `100.100.100.200`.
3. Connect **only** to the validated address (the socket pins the IP; the Host header and TLS SNI
   carry the hostname). This closes DNS rebinding between check and connect.
4. Follow redirects manually, revalidating each `Location` from scratch (max 5 hops).
5. Enforce connect/read timeouts, response header and body size caps, per-host request intervals,
   and drop header names containing whitespace or control characters.
6. Record TLS verification evidence (issuer, expiry, chain) from a second unverified handshake used
   only for inspection.

`normalise_target` additionally rejects local targets when an asset is created, so a blocked
target never reaches storage.

## Remediation policy

Remediation is the only write path to a device and has four independent gates:

1. **Server policy** — `CYBERGUARDIAN_REMEDIATION__ENABLED` (default off), maximum risk, reboot
   flag. Actions above the maximum risk are denied.
2. **Device opt-in** — `remediation_enabled` per device, switched on explicitly in the UI.
3. **Preview and approval** — `POST /remediation/preview` computes the decision, the exact setting
   changes and a SHA-256 hash over (policy, action, device, finding, snapshot, expiry). The
   approval must reference that hash, is single-use, and expires after 10 minutes. Approvals are
   stored server-side; a client cannot fabricate one.
4. **Agent allow-list** — the agent executes only `ACTIONS[action_id]`, a fixed PowerShell
   snapshot/apply/verify/rollback sequence. Task payloads never contain scripts.

The action deny-list (`DENIED_ACTION_IDS`) is explicit and tested: no action can disable Defender,
firewall, UAC or auditing. Every action records the state before and after, verifies the result
with its own check, and supports rollback (itself a verified job).

## AI isolation

- **No write path.** The AI service receives findings and returns text; it has no access to
  storage, scanners or remediation.
- **Redaction before transmission.** Tokens, keys, connection strings, private IPs and user paths
  are replaced with placeholders; the count is reported in the answer.
- **Prompt-injection isolation.** Evidence and scanned content are wrapped in
  `<<<UNTRUSTED_CONTENT>>>` markers; the system prompt instructs the model to treat them as data.
  Replies must be strict JSON matching the expected schema (one retry) and may cite only finding
  ids that were supplied; instruction-override attempts are detected and the request is refused.
- **Budgets.** Input size, daily request limit and per-route rate limits bound cost and abuse.

## Secrets at rest

| Secret | Protection |
|---|---|
| API token | File mode 0600 or environment variable; never logged; never sent to the browser. |
| Agent secrets and AI keys | Fernet encryption with `server.key` (0600) via `SecretBox`. |
| Pairing codes | Stored as SHA-256 hashes; shown once. |
| Agent credentials on the device | Windows DPAPI for the current user. |
| GitHub tokens | Per-scan tokens are never persisted (excluded from the stored document); the server-wide token lives in the environment. |
| Secret findings | Only redacted previews (first/last characters) are stored. |

## Logging

Structured JSON logs (or plain text in development) record timestamp, level, logger, request id,
method, path, status and duration. Bodies, tokens and headers are never logged. Set
`CYBERGUARDIAN_LOG_LEVEL` to control verbosity.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
