# Threat model

Scope: a self-hosted CyberGuardian installation (API + web app on one host, Windows agents on
user devices) and the people who use it. Method: assets → adversaries → abuse cases → mitigations
→ residual risk. This document is deliberately plain about what is not prevented.

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| API bearer token and `server.key` | data directory | Grant full API access; `server.key` decrypts agent secrets and AI keys at rest. |
| Agent credentials | server storage (encrypted) and device (DPAPI) | Allow a device to post scan results and remediation outcomes. |
| AI provider API keys | server storage (encrypted) | Billing and account abuse if leaked. |
| Scan results and findings | data directory / database | Reveal security weaknesses of the assessed systems. |
| GitHub tokens | per-scan request body (not stored) or server environment | Read access to (possibly private) repositories. |
| The assessed Windows device | user machine | The only system CyberGuardian can change; must never be changed without approval. |
| The server host | network | SSRF from website scans could reach internal services. |

## Adversaries

1. **External attacker** who can reach the API or web app.
2. **Malicious website or repository owner** whose content is scanned (attacking the scanner or the AI).
3. **Compromised device** on the LAN posing as an agent.
4. **Insider** with UI access who tries to run a destructive change.
5. **Malicious AI provider** or prompt-injected model output.

## Abuse cases and mitigations

| # | Abuse case | Mitigation | Residual risk |
|---|---|---|---|
| 1 | Use the website scanner to reach internal services (SSRF) | `TargetGuard` refuses loopback, private, link-local, multicast, reserved, unspecified and metadata ranges for IPv4 and IPv6 incl. tunnelled forms; DNS answers revalidated and pinned to the socket; every redirect hop revalidated; port allow-list (80/443 by default); timeouts and size caps; one HTTP client only | DNS rebinding between validation and connect is prevented by pinning; a public host that proxies to internal services cannot be detected |
| 2 | Trigger many scans to exhaust resources or third-party quotas | bearer auth, token-bucket rate limits per route class, body size limit, scan concurrency semaphore | Authenticated users can still spend their own quota |
| 3 | Steal the API token from the browser | Token kept on the server; browser uses a same-origin proxy; e2e test asserts the token never appears in responses | A compromised web server process exposes it (same trust domain) |
| 4 | Brute-force the web login | HMAC-signed HttpOnly cookie, constant-time comparison, 5 failures per IP per 15 min | Distributed attacks across many IPs are only slowed |
| 5 | Forge or replay agent messages | HMAC-SHA256 over method, path, body hash, timestamp and nonce; ±120 s skew; single-use nonces (409 on replay); single-use expiring pairing codes | A compromised device holds its own secret and can post false *scan* data |
| 6 | Agent is tricked into running an arbitrary command | Agent executes only `ACTIONS` entries keyed by id; task payloads carry ids, not scripts; server policy + per-device opt-in + approved preview | A malicious server could queue an allow-listed action on a device that opted in — limited to the five reviewed actions |
| 7 | Insider disables a security control via remediation | Allow-list contains only hardening actions (`enable_*`, `disable_smb1`); explicit `DENIED_ACTION_IDS`; preview shows exact changes; approval bound to preview hash and expires | None identified beyond the reviewed actions' own risks (rollback available for all five) |
| 8 | Scanned content instructs the AI to ignore its rules | Untrusted content wrapped in `<<<UNTRUSTED_CONTENT>>>` markers with explicit instructions to treat it as data; output parsed as strict JSON; citations validated against provided finding ids; override attempts detected and refused | A sufficiently clever injection may degrade answer quality — never escalate to actions, because the AI has no write path |
| 9 | Secrets leak to the AI provider or into logs | `Redactor` masks tokens, keys, connection strings, private IPs and user paths before any request; secret findings store redacted previews only; logs never record bodies | Unknown secret formats may pass redaction; disable AI or use local Ollama if this is unacceptable |
| 10 | GitHub token persisted or leaked | Per-scan tokens are held in browser session storage and sent only with the scan request; never stored server-side (kept in memory for the task's lifetime); server-wide token lives only in env | Browser extensions can read session storage |
| 11 | Tamper with data at rest | JSON files written atomically with mode 0600; secrets encrypted with Fernet (`server.key`, 0600); SQLite/PostgreSQL rely on file/database permissions | No signing of documents; an attacker with disk access can alter results |
| 12 | CSV exports used for formula injection | Cells starting with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with a quote | None identified |
| 13 | Dependency or workflow compromise | Locked dependencies, pip-audit / npm audit / gitleaks / CodeQL in CI, pinned action SHAs, minimal workflow permissions, Dependabot | Zero-day vulnerabilities before a fix is published |

## Explicitly out of scope

- Protecting the assessed systems themselves (CyberGuardian reports; it does not harden automatically beyond the five allow-listed actions).
- Defensive isolation if the server host is already compromised.
- Protecting against the operator reading their own scan data.

## Reporting

See [SECURITY.md](../SECURITY.md).
