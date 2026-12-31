# Deployment

CyberGuardian is designed to be self-hosted. The default configuration listens on localhost with
no external dependencies; this page covers running it for other people.

## Deployment modes

| Mode | What it looks like |
|---|---|
| Local (default) | `make dev` or `cyberguardian-api` + `next start` on one machine; web app open at `http://localhost:3000`; API on `127.0.0.1:8787`. |
| Hosted, containers | `docker compose up --build -d` behind TLS; web app protected by a password; API reachable only from the web container. |
| Hosted, bare process | Two processes managed by systemd (units below), PostgreSQL storage, reverse proxy with TLS. |

## Production checklist

1. `CYBERGUARDIAN_ENVIRONMENT=production`. This refuses the JSON backend and refuses to bind to all interfaces without a token.
2. Storage: `sqlite` or `postgres`.
3. `CYBERGUARDIAN_API_TOKEN`: 32+ random bytes (`python -c "import secrets; print(secrets.token_urlsafe(32))"`).
4. `CYBERGUARDIAN_WEB_PASSWORD`: a strong password; without it the web app is open to anyone who can reach it.
5. TLS in front (Caddy, nginx, Traefik). The session cookie is marked `Secure` when `X-Forwarded-Proto: https` is present.
6. Keep the API port private: bind the API to `127.0.0.1` or keep it inside the container network. The web app talks to it with `CYBERGUARDIAN_API_URL`.
7. Back up the data directory, including `server.key`.
8. Decide on AI: leave it unconfigured, use local Ollama, or document that redacted findings go to your cloud provider.
9. Remediation stays off until you enable the server policy **and** opt in per device.

## Environment variables

See [`.env.example`](../.env.example) for the full annotated list. Nested settings use a double
underscore (`CYBERGUARDIAN_STORAGE__BACKEND`), lists accept comma-separated values.

## Reverse proxy

Example Caddyfile:

```
cg.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

Example nginx server block:

```nginx
server {
    listen 443 ssl http2;
    server_name cg.example.com;
    ssl_certificate     /etc/letsencrypt/live/cg.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cg.example.com/privkey.pem;
    client_max_body_size 2m;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

The web app forwards `X-Forwarded-For` into its login rate limiter. Do not expose `/api/v1` of the
FastAPI process directly; the Next.js proxy adds the token.

## systemd units (bare process)

`/etc/systemd/system/cyberguardian-api.service`:

```ini
[Unit]
Description=CyberGuardian API
After=network.target

[Service]
User=cyberguardian
WorkingDirectory=/opt/cyberguardian
EnvironmentFile=/etc/cyberguardian/api.env
ExecStart=/opt/cyberguardian/.venv/bin/cyberguardian-api --host 127.0.0.1 --port 8787
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/cyberguardian

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/cyberguardian-web.service`:

```ini
[Unit]
Description=CyberGuardian web
After=cyberguardian-api.service

[Service]
User=cyberguardian
WorkingDirectory=/opt/cyberguardian/apps/web
EnvironmentFile=/etc/cyberguardian/web.env
ExecStart=/usr/bin/npm run start -- -H 127.0.0.1 -p 3000
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

`api.env` holds the production variables; `web.env` holds `CYBERGUARDIAN_API_URL`,
`CYBERGUARDIAN_API_TOKEN`, `CYBERGUARDIAN_WEB_PASSWORD` and `NODE_ENV=production`.

## Containers

`deploy/Dockerfile.api` and `deploy/Dockerfile.web` build non-root images with health checks.
`docker-compose.yml` wires them together with a shared token and password from `.env`, SQLite by
default, and publishes the web app on `127.0.0.1:3000` unless `CYBERGUARDIAN_WEB_BIND` says
otherwise. For PostgreSQL, set `CYBERGUARDIAN_STORAGE__BACKEND=postgres` and
`CYBERGUARDIAN_STORAGE__URL`, and add a database service.

## Scaling notes

- Background scans run inside the API process with a concurrency semaphore
  (`CYBERGUARDIAN_MAX_CONCURRENT_SCANS`). One API process is assumed; for multiple processes use
  PostgreSQL and run scans in a dedicated worker (not provided in this release).
- Rate limits and login throttling are in-memory per process.
- AI conversations and reports are stored server-side; there are no external caches.

## Upgrades and rollback

Upgrade steps are in [installation.md](installation.md#upgrade). To roll back, check out the
previous version and restore the data directory backup taken before the upgrade; storage records
are versioned by the contracts, and newer records may not load in older code.

## Hardening summary

| Control | Where |
|---|---|
| Bearer token on every non-public route | API |
| Password login with rate limiting | Web app |
| Origin checks, body limits, rate limits, security headers | API middleware |
| SSRF guard with pinned connections | `net/` |
| Allow-listed remediation with single-use approvals | `remediation/`, API, agent |
| Secrets encrypted at rest | `crypto.SecretBox`, DPAPI on devices |
| Non-root containers, pinned dependencies and actions | `deploy/`, `.github/` |
