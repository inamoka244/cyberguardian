"""``cyberguardian-api`` command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from cyberguardian import __version__
from cyberguardian.config import Settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberguardian-api", description="CyberGuardian API server")
    parser.add_argument("--host", help="Bind address (default: 127.0.0.1; set CYBERGUARDIAN_HOST)")
    parser.add_argument("--port", type=int, help="Bind port (default: 8787; set CYBERGUARDIAN_PORT)")
    parser.add_argument("--check-config", action="store_true", help="Validate configuration and exit")
    parser.add_argument(
        "--print-config",
        action="store_true",
        help="Print the non-secret configuration summary and exit",
    )
    args = parser.parse_args(argv)
    try:
        settings = Settings()
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.check_config or args.print_config:
        summary = settings.public_summary()
        summary["host"] = settings.host
        summary["port"] = settings.port
        print(json.dumps(summary, indent=2))
        if args.check_config:
            token = settings.resolved_api_token()
            print(  # noqa: T201
                f"API token: configured ({len(token)} characters); the web app reads it from "
                f"{settings.data_dir / 'api_token'} or CYBERGUARDIAN_API_TOKEN"
            )
        return 0

    import uvicorn

    from cyberguardian_api.app import create_app
    from cyberguardian_api.logging_setup import configure_logging

    configure_logging(settings.log_level, as_json=settings.log_json)
    app = create_app(settings)
    if settings.environment == "standalone":
        print(
            f"CyberGuardian API {__version__} listening on http://{settings.host}:{settings.port} (docs at /api/docs)",
            flush=True,
        )
        print(
            f"Data directory: {settings.data_dir.resolve()}  ·  storage: {settings.storage.backend}",
            flush=True,
        )
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
