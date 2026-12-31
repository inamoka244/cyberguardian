# Privacy

CyberGuardian is self-hosted and local-first. This page states exactly what is collected, where it
is stored and when it can leave your machine.

## Data collected

| Source | Data | Stored on the server |
|---|---|---|
| Windows device (agent) | Security configuration read from Windows: Defender status, firewall profiles, BitLocker volume status, UAC level, Secure Boot state, RDP settings, SMB features, update history and OS lifecycle, screen-lock policies, device name, OS version, admin status | Yes — as scan results with evidence. No personal files, documents, browsing history, passwords or keystrokes are read. |
| Website scan | Public HTTP responses of the scanned host: headers, cookies (names and attributes, not values), TLS certificate metadata, DNS records, `security.txt` content | Yes — as check results and evidence. |
| GitHub repository | Repository tree, manifest and lockfile contents, workflow files, small source files (in memory only), branch protection settings | Dependency names and versions, secret **previews** (redacted), code pattern locations. File contents are not stored. |
| GitHub token (optional) | Used for the scan only | Per-scan tokens are never stored; a server-wide token stays in the environment. |
| Operator | AI provider keys, remediation settings, pairing labels, finding notes | Yes — keys encrypted at rest. |
| Browser | Session cookie (only when a password is configured) | Not stored server-side; signed, HttpOnly, 12 hours. |

No analytics, telemetry or crash reporting of any kind is included. The Next.js build disables
telemetry in the container images (`NEXT_TELEMETRY_DISABLED=1`); set the same variable for local development if you wish.

## When data leaves your machine

| Recipient | When | What |
|---|---|---|
| The scanned website | When you scan it | Ordinary HTTP(S) requests to the public pages and `/.well-known/security.txt`. |
| GitHub | When you audit a repository | REST API requests for public data; your token if you provide one. |
| OSV.dev | When a repository audit finds dependencies | Package names and versions (batched JSON). No code. |
| AI provider | Only when you configure one and use the assistant, summarize or generate an AI report | Redacted findings and check results (see [ai-providers.md](ai-providers.md)). With Ollama this stays on your machine. |

Nothing else. There is no phone-home, update check or usage statistics.

## Where data lives

Everything is in the data directory (`CYBERGUARDIAN_DATA_DIR`, default `./data`) or the configured
database: scan results, findings, device records, reports, conversations and settings. Secrets are
encrypted (`server.key`). Back up and delete this directory to control the data completely. See
[storage.md](storage.md) and [installation.md](installation.md#uninstall).

## Retention

There is no automatic deletion. Scans, findings and reports remain until you delete them in the
interface or remove the data directory. Nonces and expired pairing challenges are pruned by the
server.

## Running CyberGuardian for other people

If you host CyberGuardian for a team, the people whose devices are audited should know that
security settings are being read. Pairing is always an explicit action on the device, the agent
shows its state with `cyberguardian-agent status`, and `cyberguardian-agent unpair` removes its
credentials. Remediation is never enabled silently.
