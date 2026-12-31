"""``cyberguardian-agent`` command-line entry point (Windows local agent)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import sys
from pathlib import Path

from cyberguardian_agent.runtime import (
    AgentClient,
    AgentConfig,
    AgentError,
    AgentRuntime,
    CommandRunner,
    CredentialStore,
    _is_admin,
    collect,
    device_info,
    validate_server_url,
)

DEFAULT_STATE = Path.home() / ".cyberguardian" / "agent.json"


def os_localappdata() -> Path:
    """Per-user local application data directory on Windows (falls back to the home directory)."""
    local = os.environ.get("LOCALAPPDATA")
    return Path(local) if local else Path.home() / "AppData" / "Local"


def default_state_path() -> Path:
    """Where the agent keeps its (DPAPI-protected) credentials by default."""
    if platform.system() == "Windows":
        return os_localappdata() / "CyberGuardian" / "agent.json"
    return DEFAULT_STATE


def _store(path: str | None) -> CredentialStore:
    return CredentialStore(Path(path) if path else default_state_path())


async def _pair(args: argparse.Namespace) -> int:
    url = validate_server_url(args.server)
    client = AgentClient(url)
    try:
        creds = await client.pair(args.pairing_id, args.pairing_code, device_info())
    except AgentError as exc:
        print(f"Pairing failed: {exc}", file=sys.stderr)
        return 1
    finally:
        await client.aclose()
    _store(args.state).save(
        {
            "server_url": url,
            "device_id": creds["device_id"],
            "agent_token": creds["agent_token"],
            "hmac_secret": creds["hmac_secret"],
        }
    )
    print(f"Paired successfully as device {creds['device_id']}. Credentials stored with DPAPI protection.")
    print("Start the agent with: cyberguardian-agent run")
    return 0


def _load(args: argparse.Namespace) -> dict[str, str]:
    creds = _store(args.state).load()
    if not creds or "server_url" not in creds:
        print("Agent is not paired. Run 'cyberguardian-agent pair' first.", file=sys.stderr)
        raise SystemExit(2)
    return creds


async def _run(args: argparse.Namespace) -> int:
    creds = _load(args)
    if args.allow_remediation and not _is_admin():
        print("Warning: remediation requires an elevated (administrator) prompt.", file=sys.stderr)
    client = AgentClient(creds["server_url"])
    client.credentials = creds
    config = AgentConfig(
        server_url=creds["server_url"],
        poll_interval=args.poll_interval,
        remediation_enabled=args.allow_remediation,
        once=args.once,
    )
    runtime = AgentRuntime(client, config)
    try:
        await runtime.run_forever()
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        await client.aclose()
    return 0


async def _status(args: argparse.Namespace) -> int:
    creds = _load(args)
    client = AgentClient(creds["server_url"])
    client.credentials = creds
    try:
        tasks = await client.fetch_tasks()
        await client.heartbeat(False)
    finally:
        await client.aclose()
    print(
        json.dumps(
            {
                "device_id": creds["device_id"],
                "server": creds["server_url"],
                "pending_tasks": len(tasks),
                "admin": _is_admin(),
                "host": device_info()["hostname"],
            },
            indent=2,
        )
    )
    return 0


async def _doctor(args: argparse.Namespace) -> int:
    report: dict[str, object] = {
        "os": platform.system(),
        "release": platform.release(),
        "python": platform.python_version(),
        "is_admin": _is_admin(),
        "hostname": device_info()["hostname"],
    }
    if platform.system() != "Windows":
        report["collector"] = "not available on this platform (Windows only)"
    else:
        try:
            payload = await collect(CommandRunner())
            report["collector"] = "ok"
            report["sections"] = sorted(
                k for k in payload if isinstance(payload.get(k), dict) and "error" not in payload[k]
            )
            report["errors"] = {k: v["error"] for k, v in payload.items() if isinstance(v, dict) and "error" in v}
        except AgentError as exc:
            report["collector"] = f"failed: {exc}"
    print(json.dumps(report, indent=2))
    return 0


async def _scan_local(args: argparse.Namespace) -> int:
    """Collect and evaluate locally without a server (prints the report to stdout)."""
    from cyberguardian.collectors import evaluate
    from cyberguardian.rules.scoring import score_results

    payload = await collect(CommandRunner())
    results = evaluate(payload)
    summary = score_results(results)
    print(f"Score: {summary.score} ({summary.grade})  coverage: {int((summary.coverage or 0) * 100)}%")
    for r in results:
        if r.status.value in ("fail", "warning"):
            print(f"  [{r.severity.value.upper() if r.severity else r.status.value}] {r.check_id}: {r.observed}")
    return 0 if (summary.score or 0) >= 80 else 1


def _unpair(args: argparse.Namespace) -> int:
    _store(args.state).clear()
    print("Local credentials removed. Remove the device in the CyberGuardian UI to revoke it server-side.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyberguardian-agent", description="CyberGuardian Windows local agent (outbound-only)"
    )
    parser.add_argument("--state", help="Credential file path")
    parser.add_argument("--version", action="store_true", help="Print the agent version and exit")
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("pair", help="Pair this device with a CyberGuardian server")
    p.add_argument("--server", required=True, help="Server URL, e.g. http://127.0.0.1:8787 or https://cg.example.com")
    p.add_argument("--pairing-id", required=True)
    p.add_argument("--pairing-code", required=True)
    p.add_argument("--code", help="Alias of --pairing-code")
    p.set_defaults(func=_pair)
    r = sub.add_parser("run", help="Run the agent loop")
    r.add_argument("--poll-interval", type=int, default=15)
    r.add_argument(
        "--allow-remediation", action="store_true", help="Enable policy-controlled remediation on this device"
    )
    r.add_argument("--once", action="store_true", help="Process pending tasks once and exit")
    r.set_defaults(func=_run)
    s = sub.add_parser("status", help="Check connectivity and pending tasks")
    s.set_defaults(func=_status)
    d = sub.add_parser("doctor", help="Run the collector locally and report errors")
    d.set_defaults(func=_doctor)
    sl = sub.add_parser("scan-local", help="Audit this device locally without a server")
    sl.set_defaults(func=_scan_local)
    u = sub.add_parser("unpair", help="Remove local credentials")
    u.set_defaults(func=_unpair)
    args = parser.parse_args(argv)
    if not args.version and not args.command:
        parser.error("a command is required (pair, run, status, doctor, scan-local, unpair)")
    if args.version:
        from cyberguardian import __version__

        print(f"cyberguardian-agent {__version__}")
        return 0
    if getattr(args, "code", None) and not getattr(args, "pairing_code", None):
        args.pairing_code = args.code
    result = args.func(args)
    if asyncio.iscoroutine(result):
        return int(asyncio.run(result))
    return int(result)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
