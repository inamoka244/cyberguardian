"""Agent tests: run the real agent runtime against the real API through an ASGI transport.

PowerShell is replaced by a scripted command runner, so collector/remediation logic is
exercised on Linux while actual Windows execution is covered only by the mocks below.
"""

from __future__ import annotations

import json
import platform
from pathlib import Path
from typing import Any

import httpx
import pytest

from cyberguardian_agent.runtime import (
    AgentClient,
    AgentConfig,
    AgentError,
    AgentRuntime,
    CommandRunner,
    CredentialStore,
    collect,
    execute_action,
    validate_server_url,
)
from cyberguardian_api.app import create_app

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class ScriptedRunner:
    """Returns canned PowerShell output keyed by a substring of the snippet."""

    def __init__(self, responses: list[tuple[str, Any]], *, admin: bool = True) -> None:
        self.responses = responses
        self.admin = admin
        self.calls: list[str] = []

    async def __call__(self, snippet: str) -> tuple[int, str, str]:
        self.calls.append(snippet)
        # The most specific (longest) matching key wins, mirroring how snippets share suffixes.
        matches = [key for key, _ in self.responses if key in snippet]
        if matches:
            value = dict(self.responses)[max(matches, key=len)]
            if isinstance(value, Exception):
                raise value
            if callable(value):
                return value(snippet)
            if isinstance(value, tuple):
                return value
            return 0, value, ""
        return 1, "", f"no scripted response for: {snippet[:80]}"


def collector_output(payload_sections: dict[str, Any]) -> str:
    body = json.dumps(
        {
            "collector_version": 1,
            "admin": True,
            "collected_at": "2026-12-31T00:00:00Z",
            "hostname": "L",
            "sections": payload_sections,
        }
    )
    return f"__CG_JSON_START__\n{body}\n__CG_JSON_END__\n"


@pytest.fixture
async def stack(tmp_path: Path):
    from cyberguardian.config import Settings

    app = create_app(Settings(data_dir=tmp_path, api_token=TOKEN, ratelimit={"enabled": False}))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ui:
            ui.headers.update(AUTH)
            yield ui, transport


async def paired_client(
    ui: httpx.AsyncClient, transport: httpx.AsyncBaseTransport
) -> tuple[AgentClient, dict[str, Any]]:
    pairing = (await ui.post("/api/v1/pairings", json={})).json()
    client = AgentClient("http://127.0.0.1:8787", transport=transport)
    creds = await client.pair(pairing["id"], pairing["code"], {"hostname": "LAPTOP", "is_admin": True})
    client.credentials = creds
    return client, creds


# ------------------------------------------------------------------ unit


def test_validate_server_url_requires_tls_off_loopback():
    assert validate_server_url("http://127.0.0.1:8787/") == "http://127.0.0.1:8787"
    assert validate_server_url("https://cg.example.com") == "https://cg.example.com"
    for bad in ("http://cg.example.com", "ftp://x", "http://192.168.1.10:8787", "nope"):
        with pytest.raises(AgentError):
            validate_server_url(bad)


def test_credential_store_round_trip(tmp_path: Path):
    store = CredentialStore(tmp_path / "creds.json")
    assert store.load() is None
    store.save({"agent_token": "abc", "hmac_secret": "xyz"})
    loaded = store.load()
    assert loaded == {"agent_token": "abc", "hmac_secret": "xyz"}
    if platform.system() != "Windows":
        assert "abc" not in (tmp_path / "creds.json").read_text()  # obfuscated at rest (DPAPI on Windows)
    store.clear()
    assert store.load() is None


async def test_collect_parses_sentinel_output_and_version():
    runner = ScriptedRunner([(".ps1'", collector_output({"os": {"caption": "Microsoft Windows 11 Pro"}}))])
    payload = await collect(CommandRunner(runner=runner))
    assert payload["admin"] is True and payload["collector_version"] == 1 and "Windows" in payload["os"]["caption"]
    bad = ScriptedRunner(
        [
            (
                ".ps1'",
                collector_output({"collector_version": 99, "os": {}}).replace(
                    '"collector_version": 1', '"collector_version": 99'
                ),
            )
        ]
    )
    with pytest.raises(AgentError):
        await collect(CommandRunner(runner=bad))
    with pytest.raises(AgentError, match="Collector failed"):
        await collect(CommandRunner(runner=ScriptedRunner([(".ps1'", "no sentinel")])))


async def test_execute_action_refuses_non_allowlisted_and_requires_admin():
    runner = ScriptedRunner([])
    r = await execute_action(CommandRunner(runner=runner), "win.disable_firewall")
    assert r.outcome == "rejected_by_policy" and runner.calls == []
    r = await execute_action(CommandRunner(runner=ScriptedRunner([], admin=False)), "win.enable_firewall_profiles")
    assert r.outcome == "precondition_failed" and "administrator" in r.output


async def test_execute_action_applies_and_verifies():
    state = {"profiles": [{"Name": "Domain", "Enabled": True}, {"Name": "Public", "Enabled": False}]}

    def snapshot(_snippet: str) -> tuple[int, str, str]:
        return 0, json.dumps(state), ""

    def apply(_snippet: str) -> tuple[int, str, str]:
        state["profiles"][1]["Enabled"] = True
        return 0, json.dumps(state), ""

    runner = ScriptedRunner(
        [
            ("Select-Object Name,Enabled", snapshot),
            ("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True", apply),
        ]
    )
    r = await execute_action(CommandRunner(runner=runner), "win.enable_firewall_profiles", is_admin=True)
    assert r.outcome == "applied" and r.verification == "pass"
    assert r.before == {"profiles": [{"name": "Domain", "enabled": True}, {"name": "Public", "enabled": False}]}
    assert r.after["profiles"][1]["enabled"] is True
    assert sum("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True" in c for c in runner.calls) == 1
    # rollback from snapshot
    runner = ScriptedRunner(
        [
            ("Select-Object Name,Enabled", '{"profiles": [{"Name": "Public", "Enabled": true}]}'),
            (
                "-Name 'Public' -Enabled $false",
                '{"profiles": [{"Name": "Public", "Enabled": false}]}',
            ),
        ]
    )
    r = await execute_action(
        CommandRunner(runner=runner),
        "win.enable_firewall_profiles",
        rollback_snapshot={"profiles": [{"name": "Public", "enabled": False}]},
        is_admin=True,
    )
    assert r.outcome == "applied" and any("-Name 'Public' -Enabled $false" in c for c in runner.calls)
    r = await execute_action(
        CommandRunner(
            runner=ScriptedRunner([("Select-Object", '{"profiles": [{"Name": "Public", "Enabled": true}]}')])
        ),
        "win.enable_firewall_profiles",
        rollback_snapshot={"profiles": [{"name": "'; rm -rf /", "enabled": True}]},
        is_admin=True,
    )
    assert r.outcome == "rejected_by_policy" and "snapshot rejected" in r.output.lower()


async def test_execute_action_already_desired_and_failure():
    r = await execute_action(
        CommandRunner(
            runner=ScriptedRunner(
                [
                    (
                        "Select-Object Name,Enabled",
                        '{"profiles": [{"Name": "Public", "Enabled": true}]}',
                    )
                ]
            )
        ),
        "win.enable_firewall_profiles",
        is_admin=True,
    )
    assert r.outcome == "precondition_failed" and "already" in r.output
    runner = ScriptedRunner(
        [
            ("Select-Object Name,Enabled", '{"profiles": [{"Name": "Public", "Enabled": false}]}'),
            (
                "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
                (1, "", "Access is denied"),
            ),
        ]
    )
    r = await execute_action(CommandRunner(runner=runner), "win.enable_firewall_profiles", is_admin=True)
    assert r.outcome == "failed" and "Access is denied" in r.output


# ------------------------------------------------------------- end-to-end


async def test_agent_pairs_polls_and_submits_device_scan(stack):
    ui, transport = stack
    client, creds = await paired_client(ui, transport)
    device_asset = next(a for a in (await ui.get("/api/v1/assets")).json() if a["type"] == "device")
    scan = (await ui.post("/api/v1/scans", json={"asset_id": device_asset["id"]})).json()
    assert scan["status"] == "waiting_for_agent"
    from tests.agent.test_evaluate import healthy_payload

    sections = {k: v for k, v in healthy_payload().items() if k not in ("admin", "collector_version")}
    runner = ScriptedRunner([(".ps1'", collector_output(sections))])
    runtime = AgentRuntime(
        client,
        AgentConfig(server_url="http://127.0.0.1:8787", once=True),
        runner=CommandRunner(runner=runner),
    )
    assert await runtime.tick() == 1
    done = (await ui.get(f"/api/v1/scans/{scan['id']}")).json()
    assert done["status"] == "completed" and done["score"] == 100
    device = (await ui.get(f"/api/v1/devices/{creds['device_id']}")).json()
    assert device["status"] == "online" and device["agent_version"] == "0.1.0"
    assert await runtime.tick() == 0
    await client.aclose()


async def test_agent_remediation_requires_local_opt_in_and_allowlist(stack):
    ui, transport = stack
    client, creds = await paired_client(ui, transport)
    await ui.patch(f"/api/v1/devices/{creds['device_id']}", json={"remediation_enabled": True})
    # Forge a remediation task through storage directly (server policy would normally gate this).
    from cyberguardian.contracts.agent import AgentTask, AgentTaskKind

    storage = ui._transport.app.state.storage  # type: ignore[attr-defined]
    from datetime import timedelta

    from cyberguardian.contracts import utcnow

    task = AgentTask(
        device_id=creds["device_id"],
        kind=AgentTaskKind.REMEDIATE,
        payload={"job_id": "job_missing", "action_id": "win.disable_firewall"},
        expires_at=utcnow() + timedelta(hours=1),
    )
    await storage.put_task(task)
    runner = ScriptedRunner([])
    runtime = AgentRuntime(
        client,
        AgentConfig(server_url="http://127.0.0.1:8787", remediation_enabled=True, once=True),
        runner=CommandRunner(runner=runner),
    )
    await runtime.process(task)
    stored = await storage.get_task(task.id)
    assert stored.status.value == "failed" and "not allow-listed" in (stored.error or "")
    assert runner.calls == []
    # local opt-in off => refuses even allow-listed actions
    task2 = AgentTask(
        device_id=creds["device_id"],
        kind=AgentTaskKind.REMEDIATE,
        payload={"job_id": "j", "action_id": "win.enable_uac"},
        expires_at=utcnow() + timedelta(hours=1),
    )
    await storage.put_task(task2)
    runtime_off = AgentRuntime(
        client,
        AgentConfig(server_url="http://127.0.0.1:8787", remediation_enabled=False, once=True),
        runner=CommandRunner(runner=runner),
    )
    await runtime_off.process(task2)
    assert "not enabled" in (await storage.get_task(task2.id)).error
    await client.aclose()


async def test_agent_authentication_failure_is_reported(stack):
    ui, transport = stack
    client, creds = await paired_client(ui, transport)
    client.credentials = {**creds, "hmac_secret": "wrong"}
    with pytest.raises(AgentError, match="Authentication rejected"):
        await client.fetch_tasks()
    await client.aclose()


def test_cli_scan_local_runs_collector_and_prints_score(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    from cyberguardian_agent import cli
    from tests.agent.test_evaluate import healthy_payload

    sections = {k: v for k, v in healthy_payload().items() if k not in ("admin", "collector_version")}
    monkeypatch.setattr(cli, "collect", _fake_collect_fn(sections))
    monkeypatch.setattr(cli, "_is_admin", lambda: True)
    code = cli.main(["scan-local"])
    out = capsys.readouterr().out
    assert code == 0 and "Score: 100" in out


def _fake_collect_fn(sections: dict[str, Any]):
    async def _collect(runner: CommandRunner) -> dict[str, Any]:
        return {**sections, "admin": True, "collector_version": 1}

    return _collect


def test_cli_pair_requires_pairing_arguments():
    from cyberguardian_agent import cli

    with pytest.raises(SystemExit):
        cli.main(["pair"])


def test_agent_cli_imports_and_shows_help(capsys):
    """Regression: the CLI once called a helper at import time before it was defined."""
    from cyberguardian_agent import cli

    assert cli.default_state_path().name == "agent.json"
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "cyberguardian-agent" in capsys.readouterr().out
