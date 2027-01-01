"""Generate docs/api-reference.md from the FastAPI application (run: python scripts/gen_api_reference.py)."""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

from cyberguardian.config import Settings
from cyberguardian_api.app import create_app

OUT = Path(__file__).resolve().parent.parent / "docs" / "api-reference.md"

PREAMBLE = """# API reference

CyberGuardian exposes a versioned REST API (`/api/v1`) served by the FastAPI backend, plus an
interactive OpenAPI document at `/api/docs` when the server is running. This page is generated
from the application (`python scripts/gen_api_reference.py`) and lists every operation.

## Authentication

| Caller | Scheme |
|---|---|
| Web UI / scripts | `Authorization: Bearer <token>`. The token is printed on first start and stored in `<data_dir>/api_token` (mode 0600), or set with `CYBERGUARDIAN_API_TOKEN`. |
| Windows agent | Pairing issues a per-device secret. Every request is signed with HMAC-SHA256 over `device_id\\ntimestamp\\nnonce\\nmethod\\npath\\nsha256(body)` and sent in headers `X-CG-Device`, `X-CG-Timestamp`, `X-CG-Nonce`, `X-CG-Signature`. Timestamps must be within ±120 s and nonces are single-use. |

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
"""


def main() -> int:
    data_dir = Path(tempfile.mkdtemp(prefix="cg-apiref-"))
    try:
        app = create_app(Settings(environment="standalone", data_dir=data_dir))
        schema = app.openapi()
    finally:
        shutil.rmtree(data_dir, ignore_errors=True)
    rows = []
    for path, ops in sorted(schema["paths"].items()):
        for method, op in ops.items():
            if method == "get" and path == "/api/v1/health":
                purpose = "Liveness probe (public)"
            else:
                purpose = op.get("summary", "")
            rows.append(f"| {method.upper()} | `{path}` | {purpose} |")
    OUT.write_text(PREAMBLE + "\n".join(rows) + "\n")
    print(f"wrote {OUT} ({len(rows)} operations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
