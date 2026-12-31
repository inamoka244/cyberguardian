# Installation

CyberGuardian ships as a Python workspace (core library, API server, Windows agent) and a Next.js
web application. Everything runs locally by default; no account, database or cloud service is required.

## Requirements

| Component | Requirement |
|---|---|
| Python | 3.12 or newer |
| [uv](https://docs.astral.sh/uv/) | manages the Python workspace and virtual environment |
| Node.js | 20.9 or newer (22 recommended) with npm |
| Windows agent | Windows 10/11 with PowerShell 5.1 or newer; administrator rights only for remediation actions that need them |
| Optional | Docker and Docker Compose v2; Ollama for a local AI model; PostgreSQL 14+ for that storage backend |

## Development setup (recommended first run)

```bash
git clone https://github.com/inamoka244/cyberguardian.git
cd cyberguardian
uv sync --frozen --all-packages
cd apps/web && npm ci && cd ../..
make dev
```

`make dev` runs two processes:

- the API on `http://127.0.0.1:8787` with `CYBERGUARDIAN_DEMO_MODE=true`, which seeds a clearly
  labelled demo workspace (one website scan and one device audit, both marked `demo=true`);
- the web app on `http://localhost:3000` (the API address defaults to `http://127.0.0.1:8787`).

Open <http://localhost:3000>. The dashboard explains that it is showing demo data. Add your own
website or repository from its page and press **Scan** — real results replace the demo numbers for
that asset. To start with an empty workspace instead, run the API without the demo variable:

```bash
uv run cyberguardian-api          # data in ./data, token in ./data/api_token
cd apps/web && npm run dev
```

The web app finds the API token automatically through `CYBERGUARDIAN_DATA_DIR` (default `./data`) or
an explicit `CYBERGUARDIAN_API_TOKEN`. Configure the API address with `CYBERGUARDIAN_API_URL`.

## Pairing a Windows device

1. In the web interface open **Devices → Pair a device** and generate a code. The code is valid for
   a limited time and can be used once.
2. On the Windows device, in PowerShell:

   ```powershell
   pip install cyberguardian-agent
   cyberguardian-agent pair --server http://<server-host>:8787 --pairing-id <id> --pairing-code <code>
   cyberguardian-agent doctor     # checks collector output, admin status and connectivity
   cyberguardian-agent run        # polls for tasks; Ctrl+C to stop
   ```

3. The device appears under **Devices**. Press **Scan** to audit it. Nothing is modified: the agent
   only runs the read-only collector.
4. To allow remediation on the device, enable the server policy in **Settings**, switch on
   **Remediation** for the device, and start the agent with `--allow-remediation`. Every job still
   needs an approved preview.

The agent stores its credentials under `%LOCALAPPDATA%\CyberGuardian\agent.json`, protected with
Windows DPAPI for the current user. `cyberguardian-agent unpair` removes them. The agent only ever
makes outbound connections and refuses plain `http://` to non-loopback servers (`--insecure` is not
provided; use TLS for remote servers).

## Configuring an AI provider (optional)

Without an AI provider everything works except explanations. In **Settings → AI assistant**:

| Provider | Configuration | Data leaves the machine? |
|---|---|---|
| Ollama (local) | Base URL (default `http://127.0.0.1:11434`) and a model name such as `llama3.1:8b` | No |
| OpenAI-compatible | Base URL, model and API key (write-only, stored encrypted on the server) | Yes — redacted findings only |
| Anthropic | Model and API key (write-only) | Yes — redacted findings only |

Use **Test connection** to verify. Environment-variable equivalents are listed in [`.env.example`](../.env.example).

## Docker Compose

```bash
cp .env.example .env
# Edit .env: set CYBERGUARDIAN_API_TOKEN and CYBERGUARDIAN_WEB_PASSWORD (both required).
python -c "import secrets; print(secrets.token_urlsafe(32))"   # token generator
docker compose up --build -d
```

This starts the API (SQLite storage, data in the `cg-data` volume) and the web app on
`http://127.0.0.1:3000` behind the password login. Change `CYBERGUARDIAN_WEB_BIND=0.0.0.0` only if
you have a reason to expose it, and put TLS in front (see [deployment.md](deployment.md)).

Health checks are built in: `docker compose ps` reports `healthy` when `/api/v1/health` answers and
the web app serves its pages.

## Health checks

| Check | Command / expectation |
|---|---|
| API liveness | `curl -s http://127.0.0.1:8787/api/v1/health` → `{"status":"ok",...}` |
| API configuration | `cyberguardian-api --check-config` prints the non-secret summary and exits 0 |
| Agent | `cyberguardian-agent doctor` on the device |
| Web app | `GET /login` returns 200 (also used by the container health check) |
| System status | `GET /api/v1/system/status` (bearer token) — version, storage backend, checks available, background tasks |

## Backup

Everything the server knows lives in the data directory:

- `api_token` — the bearer token (mode 0600). Keep it secret; anyone with it can use the API.
- `server.key` — key used to encrypt agent secrets and AI keys at rest. **If you lose this file, paired devices must be re-paired and API keys re-entered.**
- Storage: `*.json` files (JSON backend), `cyberguardian.db` (SQLite) or your PostgreSQL database.

Back up the whole directory while the server is stopped (or use `sqlite3 .backup` / `pg_dump` for
databases). To restore, stop the server, copy the directory back and start it again.

## Upgrade

1. Read [CHANGELOG.md](../CHANGELOG.md) for breaking changes.
2. Stop the server and back up the data directory.
3. `git pull && uv sync --frozen --all-packages && (cd apps/web && npm ci)`, then rebuild with
   `docker compose up --build -d` if you use containers.
4. Start the server; the storage layer migrates existing records on startup.

## Uninstall

- Stop the processes (`docker compose down` for containers; add `-v` to delete the data volume).
- Delete the data directory (`./data` by default) to remove all scan results and secrets.
- On Windows devices run `cyberguardian-agent unpair`, then `pip uninstall cyberguardian-agent`.
- In the web interface, **Devices → Forget** removes a device and its credentials from the server.

## Next steps

- [deployment.md](deployment.md) — production configuration, TLS, reverse proxy, PostgreSQL.
- [privacy.md](privacy.md) — exactly what is stored and what may leave your machine.
