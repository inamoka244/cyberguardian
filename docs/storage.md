# Storage

All persistent state goes through the `StorageBackend` protocol in
`packages/core/src/cyberguardian/storage/base.py`. Three implementations satisfy it and are checked
by the same conformance tests (`tests/unit/test_storage.py`, run for every backend when the
corresponding service is available).

| Backend | Setting | Best for | Notes |
|---|---|---|---|
| JSON files | `CYBERGUARDIAN_STORAGE__BACKEND=json` (default) | Personal use, one process, no database | One file per collection under the data directory, atomic writes (temp file + rename), mode 0600. Not for production: no locking across processes. |
| SQLite | `…__BACKEND=sqlite`, optional `…__PATH` (default `<data_dir>/cyberguardian.db`) | Single server, laptops and small teams | WAL mode; documents stored as JSON with indexed columns for the queries the API needs. |
| PostgreSQL | `…__BACKEND=postgres`, `…__URL=postgresql://…` | Teams, hosted deployments, backups | JSONB documents with the same indexed columns; requires the `postgres` extra: `uv sync --all-packages --extra postgres`. |

Switching backends for an existing installation is not automatic: export findings and reports
first, then start with an empty backend.

## What is stored

| Collection | Record | Key fields |
|---|---|---|
| `assets` | `Asset` | id, type, target, latest score, verification |
| `scans` | `Scan` + `CheckResult[]` | id, asset, status, summary, results, coverage |
| `findings` | `Finding` | id, asset, scan, check, severity, confidence, status, evidence |
| `devices` | `Device` | id, info, agent version, token hash, encrypted secrets, remediation flag |
| `pairings` | `PairingChallenge` | code hash, expiry, consumed |
| `tasks` | `AgentTask` | device, kind, payload, status, expiry |
| `jobs` | `RemediationJob` + approvals | action, device, before/after, verification, rollback link |
| `reports` | `Report` | title, scan ids, rendered content |
| `conversations` | `Conversation` | messages (user/assistant only) |
| `kv` | settings, previews, demo flags | non-secret runtime settings; secrets are encrypted |
| `nonces` | replay protection | nonce, expiry (pruned) |

## Secrets

`Device.encrypted_secrets` holds the agent token and HMAC secret encrypted with `SecretBox`
(Fernet, key in `<data_dir>/server.key`). `Device.public()` strips them before anything is
returned by the API. The API token is stored separately in `<data_dir>/api_token`.

## Conformance tests

`tests/unit/test_storage.py` runs the same round-trip, cascade, device, pairing, replay-protection,
report and conversation tests against each backend. PostgreSQL tests run when
`CYBERGUARDIAN_TEST_POSTGRES_DSN` is set (CI provides a PostgreSQL service; locally you can use
any PostgreSQL 14+ instance).

## Backups

See [installation.md](installation.md#backup). JSON: copy the directory. SQLite: `sqlite3
cyberguardian.db ".backup backup.db"`. PostgreSQL: `pg_dump`.
