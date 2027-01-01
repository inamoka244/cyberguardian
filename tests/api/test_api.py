"""End-to-end API tests using the ASGI transport (no network)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from cyberguardian.ai import ProviderResult
from cyberguardian.contracts.enums import CheckStatus
from cyberguardian_api.app import create_app
from cyberguardian_api.auth import sign_agent_request

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class ScriptedAI:
    kind = "ollama"
    model = "scripted"

    def __init__(self, *replies: str) -> None:
        self.replies = list(replies)
        self.calls: list[list[dict[str, str]]] = []

    async def complete(
        self, messages: list[dict[str, str]], *, json_mode: bool = True, max_tokens: int = 1200
    ) -> ProviderResult:
        self.calls.append(messages)
        return ProviderResult(text=self.replies.pop(0) if len(self.replies) > 1 else self.replies[0], model=self.model)

    async def test_connection(self) -> tuple[bool, str]:
        return True, "ok"


def fake_website_results(host: str = "site.example", *, extended: bool = False):
    from cyberguardian.rules import checks_for_scanner
    from cyberguardian.rules.verdicts import verdict

    out = []
    for c in checks_for_scanner("website", extended=extended):
        if c.id == "web.headers.hsts":
            out.append(verdict(c.id, CheckStatus.FAIL, observed="Header missing", evidence={"max_age": 0}))
        elif c.id == "web.dns.caa":
            out.append(verdict(c.id, CheckStatus.WARNING, observed="No CAA record"))
        elif c.id == "web.tls.protocols":
            out.append(verdict(c.id, CheckStatus.ERROR, message="not evaluated", error="x"))
        else:
            out.append(verdict(c.id, CheckStatus.PASS, observed="ok"))
    return out


@pytest.fixture
async def app(tmp_path: Path):
    from cyberguardian.config import Settings

    settings = Settings(data_dir=tmp_path, api_token=TOKEN, ratelimit={"enabled": False})
    application = create_app(settings)
    state = application.state.services_state
    from cyberguardian.scanners.website import WebsiteScanner

    class FakeScanner(WebsiteScanner):
        async def scan(self, host: str, *, extended: bool = False):
            return fake_website_results(host, extended=extended)

    from cyberguardian.net.client import SafeHttpClient

    state_spawn = state.spawn

    def make_scanner():
        return FakeScanner(SafeHttpClient())

    from cyberguardian_api import services

    original = services.ScanService.website_scanner
    services.ScanService.website_scanner = lambda self: make_scanner()
    async with (
        application.router.lifespan_context(application),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=application), base_url="http://testserver") as client,
    ):
        client.headers.update(AUTH)
        yield client, application, state
    services.ScanService.website_scanner = original
    _ = state_spawn


async def _wait_scan(client: httpx.AsyncClient, scan_id: str) -> dict[str, Any]:
    for _ in range(50):
        scan = (await client.get(f"/api/v1/scans/{scan_id}")).json()
        if scan["status"] in ("completed", "failed"):
            return scan
        await asyncio.sleep(0.05)
    raise AssertionError("scan did not finish")


# --------------------------------------------------------------------- basics


async def test_health_is_public_and_other_endpoints_require_auth(app):
    client, _application, _ = app
    resp = await client.get("/api/v1/health", headers={"Authorization": ""})
    assert resp.status_code == 200 and resp.json()["status"] == "ok"
    assert resp.headers["x-content-type-options"] == "nosniff" and resp.headers["cache-control"] == "no-store"
    for path in (
        "/api/v1/dashboard",
        "/api/v1/assets",
        "/api/v1/findings",
        "/api/v1/scans",
        "/api/v1/settings",
    ):
        r = await client.get(path, headers={"Authorization": ""})
        assert r.status_code == 401, path
    r = await client.get("/api/v1/assets", headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    r = await client.get("/api/v1/assets", headers={"Authorization": "Basic abc"})
    assert r.status_code == 401
    r = await client.get("/api/v1/dashboard")
    assert r.status_code == 200 and r.json()["overall_score"] is None  # no fake numbers
    assert r.headers["x-request-id"].startswith("req_")


async def test_validation_errors_are_structured(app):
    client, _, _ = app
    r = await client.post("/api/v1/assets", json={"type": "website", "name": "x", "target": "a b", "unexpected": 1})
    assert r.status_code == 422
    body = r.json()
    assert body["detail"] == "Invalid request" and any(
        "unexpected" in e["field"] or "target" in e["field"] for e in body["errors"]
    )


async def test_foreign_origin_is_rejected_for_mutations(app):
    client, _, _ = app
    r = await client.post(
        "/api/v1/assets",
        json={"type": "website", "name": "x", "target": "example.com"},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    r = await client.post(
        "/api/v1/assets",
        json={"type": "website", "name": "x", "target": "example.com"},
        headers={"Origin": "http://testserver"},
    )
    assert r.status_code == 201


async def test_body_size_limit(app):
    client, application, _ = app
    big = "x" * (application.state.settings.max_request_bytes + 10)
    r = await client.post(
        "/api/v1/assets",
        content=json.dumps({"type": "website", "name": big, "target": "example.com"}),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413


async def test_ssrf_targets_are_refused_at_asset_creation(app):
    client, _, _ = app
    for target in (
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "http://10.0.0.1/",
        "file:///etc/passwd",
        "https://user:pw@example.com/",
    ):
        r = await client.post("/api/v1/assets", json={"type": "website", "name": "x", "target": target})
        assert r.status_code in (403, 422), (target, r.status_code, r.text)
        assert r.json()["detail"] != "An asset with this target already exists"


async def test_asset_crud_and_duplicate(app):
    client, _, _ = app
    r = await client.post(
        "/api/v1/assets",
        json={"type": "website", "name": "Example", "target": "https://Example.com/path"},
    )
    assert r.status_code == 201
    asset = r.json()
    assert asset["target"] == "example.com" and asset["verified"] is False and asset["latest_score"] is None
    r = await client.post("/api/v1/assets", json={"type": "website", "name": "Dup", "target": "example.com"})
    assert r.status_code == 409
    r = await client.get("/api/v1/assets")
    assert [a["name"] for a in r.json()] == ["Example"]
    r = await client.delete(f"/api/v1/assets/{asset['id']}")
    assert r.status_code == 204
    assert (await client.get(f"/api/v1/assets/{asset['id']}")).status_code == 404


# ---------------------------------------------------------------------- scans


async def test_website_scan_lifecycle_produces_evidence_based_findings(app):
    client, _, _ = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    r = await client.post("/api/v1/scans", json={"asset_id": asset["id"]})
    assert r.status_code == 202
    scan = await _wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed" and scan["score"] is not None
    assert scan["severity_counts"] == {"high": 1, "informational": 1}
    assert scan["status_counts"]["error"] == 1 and scan["coverage"] < 1.0
    detail = (await client.get(f"/api/v1/scans/{scan['id']}")).json()
    assert any(c["check_id"] == "web.headers.hsts" and c["evidence"] == {"max_age": 0} for c in detail["results"])
    findings = (await client.get("/api/v1/findings", params={"asset_id": asset["id"]})).json()
    assert len(findings) == 2 and findings[0]["scan_id"] == scan["id"] and findings[0]["remediation"]
    updated_asset = (await client.get(f"/api/v1/assets/{asset['id']}")).json()
    assert updated_asset["latest_score"] == scan["score"] and updated_asset["last_scan_id"] == scan["id"]
    dash = (await client.get("/api/v1/dashboard")).json()
    assert (
        dash["overall_score"] == scan["score"] and dash["open_findings"]["total"] == 2 and dash["recommended_actions"]
    )
    listing = (await client.get("/api/v1/scans", params={"scan_type": "website"})).json()
    assert [s["id"] for s in listing] == [scan["id"]]
    export = await client.get("/api/v1/scans/export", params={"format": "csv"})
    assert export.status_code == 200 and "site.example" in export.text


async def test_extended_scan_requires_verified_domain(app):
    client, _, _ = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    r = await client.post("/api/v1/scans", json={"asset_id": asset["id"], "extended": True})
    assert r.status_code == 409
    r = await client.post(f"/api/v1/assets/{asset['id']}/verify-domain")
    assert (
        r.status_code == 201
        and r.json()["record"] == "_cyberguardian-verify.site.example"
        and r.json()["token"].startswith("cg-verify-")
    )
    out = (await client.get(f"/api/v1/assets/{asset['id']}")).json()
    assert out["verification_record"] == "_cyberguardian-verify.site.example" and out["verified"] is False


async def test_check_verification_updates_frozen_record(app, monkeypatch):
    client, _, _ = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    started = (await client.post(f"/api/v1/assets/{asset['id']}/verify-domain")).json()
    from cyberguardian.scanners import dns as dns_module

    async def no_answers(self, name, rtype):
        return []

    async def matching(self, name, rtype):
        return [f"some-prefix {started['token']}"]

    monkeypatch.setattr(dns_module.SystemDnsQuerier, "query", no_answers)
    r = await client.post(f"/api/v1/assets/{asset['id']}/check-verification")
    assert r.status_code == 200 and r.json()["verified"] is False
    out = (await client.get(f"/api/v1/assets/{asset['id']}")).json()
    assert out["verified"] is False and out["verification_token"] is not None

    monkeypatch.setattr(dns_module.SystemDnsQuerier, "query", matching)
    r = await client.post(f"/api/v1/assets/{asset['id']}/check-verification")
    assert r.status_code == 200 and r.json()["verified"] is True
    out = (await client.get(f"/api/v1/assets/{asset['id']}")).json()
    assert out["verified"] is True and out["verification_token"] is None
    # Verified domains may now run extended scans.
    r = await client.post("/api/v1/scans", json={"asset_id": asset["id"], "extended": True})
    assert r.status_code == 202


async def test_rescan_supersedes_findings_and_preserves_dispositions(app):
    client, _, _state = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    s1 = (await client.post("/api/v1/scans", json={"asset_id": asset["id"]})).json()
    await _wait_scan(client, s1["id"])
    hsts = next(f for f in (await client.get("/api/v1/findings")).json() if f["check_id"] == "web.headers.hsts")
    r = await client.patch(f"/api/v1/findings/{hsts['id']}", json={"status": "accepted_risk", "note": "behind CDN"})
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk"
    s2 = (await client.post("/api/v1/scans", json={"asset_id": asset["id"]})).json()
    await _wait_scan(client, s2["id"])
    findings = (await client.get("/api/v1/findings")).json()
    assert len(findings) == 2, "old findings must be replaced"
    assert next(f for f in findings if f["check_id"] == "web.headers.hsts")["status"] == "accepted_risk"
    cmp = (await client.get(f"/api/v1/scans/{s2['id']}/compare/{s1['id']}")).json()
    assert cmp["score_before"] == cmp["score_after"] and set(cmp["still_failing"]) == {
        "web.headers.hsts",
        "web.dns.caa",
    }


async def test_scan_for_unknown_asset_and_deletion(app):
    client, _, _ = app
    assert (await client.post("/api/v1/scans", json={"asset_id": "nope"})).status_code == 404
    assert (await client.get("/api/v1/scans/nope")).status_code == 404
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    scan = (await client.post("/api/v1/scans", json={"asset_id": asset["id"]})).json()
    await _wait_scan(client, scan["id"])
    assert (await client.delete(f"/api/v1/scans/{scan['id']}")).status_code == 204
    assert (await client.get("/api/v1/findings")).json() == []


async def test_findings_filters_and_exports(app):
    client, _, _ = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    scan = (await client.post("/api/v1/scans", json={"asset_id": asset["id"]})).json()
    await _wait_scan(client, scan["id"])
    assert len((await client.get("/api/v1/findings", params={"severity": "high"})).json()) == 1
    assert len((await client.get("/api/v1/findings", params={"severity": "critical"})).json()) == 0
    assert (await client.get("/api/v1/findings", params={"severity": "bogus"})).status_code == 422
    csv = await client.get("/api/v1/findings/export")
    assert csv.status_code == 200 and csv.text.startswith("id,asset,check_id")
    assert csv.headers["content-disposition"].startswith("attachment")
    assert (await client.patch("/api/v1/findings/ghost", json={"status": "resolved"})).status_code == 404
    assert (
        await client.patch(
            f"/api/v1/findings/{(await client.get('/api/v1/findings')).json()[0]['id']}",
            json={"status": "bogus"},
        )
    ).status_code == 422


# ------------------------------------------------------------ devices & agent


async def _pair(client: httpx.AsyncClient) -> tuple[dict[str, Any], dict[str, Any]]:
    pairing = (await client.post("/api/v1/pairings", json={"label": "laptop"})).json()
    assert pairing["code"] and pairing["command"].startswith("cyberguardian-agent pair")
    body = {
        "pairing_id": pairing["id"],
        "pairing_code": pairing["code"],
        "agent_version": "0.1.0",
        "device": {"hostname": "LAPTOP", "os_name": "Windows 11 Pro", "is_admin": True},
    }
    r = await client.post("/api/v1/agent/pair", json=body, headers={"Authorization": ""})
    assert r.status_code == 200, r.text
    creds = r.json()
    assert creds["agent_token"] and creds["hmac_secret"] and creds["device_id"]
    return pairing, creds


def signed(
    creds: dict[str, Any],
    method: str,
    path: str,
    body: bytes = b"",
    *,
    timestamp: int | None = None,
    nonce: str | None = None,
    bad_signature: bool = False,
) -> dict[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    n = nonce or re.sub("-", "", __import__("uuid").uuid4().hex)[:32]
    sig = sign_agent_request(creds["hmac_secret"], creds["device_id"], ts, n, method, path, body)
    if bad_signature:
        sig = "0" * 64
    return {
        "Authorization": f"Bearer {creds['agent_token']}",
        "X-CG-Device": creds["device_id"],
        "X-CG-Timestamp": ts,
        "X-CG-Nonce": n,
        "X-CG-Signature": sig,
        "Content-Type": "application/json",
    }


async def test_pairing_rejects_bad_codes_and_reuse(app):
    client, _, _ = app
    pairing = (await client.post("/api/v1/pairings", json={})).json()
    body = {
        "pairing_id": pairing["id"],
        "pairing_code": "WRONG-CODE",
        "agent_version": "0.1.0",
        "device": {"hostname": "X"},
    }
    r = await client.post("/api/v1/agent/pair", json=body, headers={"Authorization": ""})
    assert r.status_code == 401
    used, creds = await _pair(client)
    body = {
        "pairing_id": used["id"],
        "pairing_code": used["code"],
        "agent_version": "0.1.0",
        "device": {"hostname": "X"},
    }
    r = await client.post("/api/v1/agent/pair", json=body, headers={"Authorization": ""})
    assert r.status_code == 401  # already consumed
    assert any(p["consumed"] for p in (await client.get("/api/v1/pairings")).json())
    devices = (await client.get("/api/v1/devices")).json()
    assert (
        devices[0]["id"] == creds["device_id"]
        and "token_hash" not in devices[0]
        and "encrypted_secrets" not in devices[0]
    )
    assets = (await client.get("/api/v1/assets")).json()
    assert assets[0]["type"] == "device" and assets[0]["target"] == creds["device_id"]


async def test_agent_endpoints_require_valid_signature_and_reject_replay(app):
    client, _, _ = app
    _, creds = await _pair(client)
    path = "/api/v1/agent/tasks"
    r = await client.get(path, headers={"Authorization": f"Bearer {creds['agent_token']}"})
    assert r.status_code == 401
    r = await client.get(path, headers=signed(creds, "GET", path, bad_signature=True))
    assert r.status_code == 401
    r = await client.get(path, headers=signed(creds, "GET", path, timestamp=int(time.time()) - 600))
    assert r.status_code == 401
    headers = signed(creds, "GET", path, nonce="a" * 32)
    r = await client.get(path, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["tasks"] == []
    r = await client.get(path, headers=headers)
    assert r.status_code == 409  # replay
    hb = json.dumps({"agent_version": "0.1.0"}).encode()
    r = await client.post(
        "/api/v1/agent/heartbeat",
        content=hb,
        headers=signed(creds, "POST", "/api/v1/agent/heartbeat", hb),
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        "/api/v1/agent/heartbeat",
        content=b'{"agent_version": "0.1.0"}',
        headers=signed(creds, "POST", "/api/v1/agent/heartbeat", b"{}"),
    )
    assert r.status_code == 401  # body hash mismatch


async def test_device_scan_round_trip_via_agent(app):
    from tests.agent.test_evaluate import healthy_payload

    client, _, _ = app
    _, creds = await _pair(client)
    device_asset = next(a for a in (await client.get("/api/v1/assets")).json() if a["type"] == "device")
    scan = (await client.post("/api/v1/scans", json={"asset_id": device_asset["id"]})).json()
    assert scan["status"] == "waiting_for_agent"
    path = "/api/v1/agent/tasks"
    tasks = (await client.get(path, headers=signed(creds, "GET", path))).json()["tasks"]
    assert len(tasks) == 1 and tasks[0]["kind"] == "scan"
    result = {
        "task_id": tasks[0]["id"],
        "status": "completed",
        "data": {"raw": healthy_payload()},
        "agent_version": "0.1.0",
        "is_admin": True,
    }
    body = json.dumps(result).encode()
    r = await client.post(
        f"/api/v1/agent/tasks/{tasks[0]['id']}/result",
        content=body,
        headers=signed(creds, "POST", f"/api/v1/agent/tasks/{tasks[0]['id']}/result", body),
        params={"x": "1"},
    )
    assert r.status_code == 200, r.text
    done = (await client.get(f"/api/v1/scans/{scan['id']}")).json()
    assert done["status"] == "completed" and done["score"] == 100 and done["checks_total"] == 30
    assert done["results"][0]["check_id"].startswith("win.")
    assert (await client.get("/api/v1/findings", params={"scanner": "windows"})).json() == []
    device = (await client.get(f"/api/v1/devices/{creds['device_id']}")).json()
    assert device["status"] == "online" and device["latest_score"] == 100
    r = await client.post(
        f"/api/v1/agent/tasks/{tasks[0]['id']}/result",
        content=body,
        headers=signed(creds, "POST", f"/api/v1/agent/tasks/{tasks[0]['id']}/result", body),
    )
    assert r.status_code == 409


async def test_agent_result_with_bad_payload_fails_cleanly(app):
    client, _, _ = app
    _, creds = await _pair(client)
    device_asset = next(a for a in (await client.get("/api/v1/assets")).json() if a["type"] == "device")
    (await client.post("/api/v1/scans", json={"asset_id": device_asset["id"]})).json()
    path = "/api/v1/agent/tasks"
    task = (await client.get(path, headers=signed(creds, "GET", path))).json()["tasks"][0]
    body = json.dumps(
        {
            "task_id": task["id"],
            "status": "completed",
            "data": {"raw": {"collector_version": 99}},
            "agent_version": "0.1.0",
        }
    ).encode()
    r = await client.post(
        f"/api/v1/agent/tasks/{task['id']}/result",
        content=body,
        headers=signed(creds, "POST", f"/api/v1/agent/tasks/{task['id']}/result", body),
    )
    assert r.status_code == 422


# -------------------------------------------------------------- remediation


async def _remediable_device(
    client: httpx.AsyncClient,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    from tests.agent.test_evaluate import healthy_payload

    _, creds = await _pair(client)
    raw = healthy_payload()
    raw["firewall"]["profiles"][2]["enabled"] = False
    device_asset = next(a for a in (await client.get("/api/v1/assets")).json() if a["type"] == "device")
    scan = (await client.post("/api/v1/scans", json={"asset_id": device_asset["id"]})).json()
    path = "/api/v1/agent/tasks"
    task = (await client.get(path, headers=signed(creds, "GET", path))).json()["tasks"][0]
    body = json.dumps(
        {
            "task_id": task["id"],
            "status": "completed",
            "data": {"raw": raw},
            "agent_version": "0.1.0",
        }
    ).encode()
    assert (
        await client.post(
            f"/api/v1/agent/tasks/{task['id']}/result",
            content=body,
            headers=signed(creds, "POST", f"/api/v1/agent/tasks/{task['id']}/result", body),
        )
    ).status_code == 200
    finding = next(f for f in (await client.get("/api/v1/findings")).json() if f["check_id"] == "win.firewall.enabled")
    assert (
        finding["remediation_available"] is True and finding["remediation_action_id"] == "win.enable_firewall_profiles"
    )
    return creds, finding, scan["id"]


async def test_remediation_requires_device_opt_in(app):
    client, _, _ = app
    creds, finding, _ = await _remediable_device(client)
    r = await client.post(
        "/api/v1/remediation/preview",
        json={
            "action_id": "win.enable_firewall_profiles",
            "device_id": creds["device_id"],
            "finding_id": finding["id"],
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["decision"]["allowed"] is False and "not enabled for this device" in body["decision"]["reasons"][0]
    r = await client.post(
        "/api/v1/remediation/approvals",
        json={
            "preview_hash": body["preview_hash"],
            "action_id": body["action_id"],
            "device_id": body["device_id"],
            "finding_id": finding["id"],
            "expires_at": body["expires_at"],
            "confirm": True,
        },
    )
    assert r.status_code == 403


async def test_remediation_full_workflow_preview_approve_job_verify_rollback(app):
    client, _, _ = app
    creds, finding, _ = await _remediable_device(client)
    assert (
        await client.patch(f"/api/v1/devices/{creds['device_id']}", json={"remediation_enabled": True})
    ).status_code == 200
    actions = (await client.get("/api/v1/remediation/actions")).json()
    assert {a["id"] for a in actions} >= {
        "win.enable_firewall_profiles",
        "win.disable_smb1",
    } and all(a["rollback_available"] for a in actions)
    preview = (
        await client.post(
            "/api/v1/remediation/preview",
            json={
                "action_id": "win.enable_firewall_profiles",
                "device_id": creds["device_id"],
                "finding_id": finding["id"],
            },
        )
    ).json()
    assert preview["decision"]["allowed"] is True
    assert len(preview["changes"]) == 1 and preview["changes"][0]["proposed"] == "Enabled"
    assert preview["risk"] == "low" and preview["rollback_available"] is True and preview["requires_admin"] is True
    approve_body = {
        "preview_hash": preview["preview_hash"],
        "action_id": preview["action_id"],
        "device_id": preview["device_id"],
        "finding_id": finding["id"],
        "expires_at": preview["expires_at"],
        "confirm": True,
    }
    tampered = {**approve_body, "preview_hash": "0" * 64}
    assert (await client.post("/api/v1/remediation/approvals", json=tampered)).status_code == 409
    approval = (await client.post("/api/v1/remediation/approvals", json=approve_body)).json()
    job = (await client.post("/api/v1/remediation/jobs", params={"approval_id": approval["approval_id"]})).json()
    assert job["status"] == "awaiting_agent" and job["risk"] == "low"
    r = await client.post("/api/v1/remediation/jobs", params={"approval_id": approval["approval_id"]})
    assert r.status_code == 409  # approval is single-use
    path = "/api/v1/agent/tasks"
    task = (await client.get(path, headers=signed(creds, "GET", path))).json()["tasks"][0]
    assert task["kind"] == "remediate" and task["payload"]["action_id"] == "win.enable_firewall_profiles"
    outcome = {
        "action_id": "win.enable_firewall_profiles",
        "outcome": "applied",
        "before": {
            "profiles": [
                {"name": "Domain", "enabled": True},
                {"name": "Private", "enabled": True},
                {"name": "Public", "enabled": False},
            ]
        },
        "after": {
            "profiles": [
                {"name": "Domain", "enabled": True},
                {"name": "Private", "enabled": True},
                {"name": "Public", "enabled": True},
            ]
        },
        "verification_status": "pass",
        "output": "ok",
    }
    body = json.dumps(
        {"task_id": task["id"], "status": "completed", "data": outcome, "agent_version": "0.1.0"}
    ).encode()
    assert (
        await client.post(
            f"/api/v1/agent/tasks/{task['id']}/result",
            content=body,
            headers=signed(creds, "POST", f"/api/v1/agent/tasks/{task['id']}/result", body),
        )
    ).status_code == 200
    done = (await client.get(f"/api/v1/remediation/jobs/{job['id']}")).json()
    assert (
        done["status"] == "succeeded"
        and done["verification_status"] == "pass"
        and done["before"]["profiles"][2]["enabled"] is False
    )
    f = (await client.get(f"/api/v1/findings/{finding['id']}")).json()
    assert f["status"] == "in_progress"
    rb = (await client.get(f"/api/v1/remediation/jobs/{job['id']}/rollback/preview")).json()
    assert rb["restore"] == done["before"] and rb["preview_hash"]
    rb_body = {
        "preview_hash": rb["preview_hash"],
        "action_id": job["action_id"],
        "device_id": job["device_id"],
        "finding_id": None,
        "expires_at": rb["expires_at"],
        "confirm": True,
    }
    assert (
        await client.post(
            f"/api/v1/remediation/jobs/{job['id']}/rollback",
            json={**rb_body, "preview_hash": "f" * 64},
        )
    ).status_code == 409
    rb_job = (await client.post(f"/api/v1/remediation/jobs/{job['id']}/rollback", json=rb_body)).json()
    assert rb_job["is_rollback"] is True and rb_job["status"] == "awaiting_agent"
    task = (await client.get(path, headers=signed(creds, "GET", path))).json()["tasks"][0]
    assert task["kind"] == "rollback" and task["payload"]["snapshot"] == done["before"]
    outcome["outcome"] = "applied"
    outcome["after"] = {
        "profiles": [
            {"name": "Domain", "enabled": True},
            {"name": "Private", "enabled": True},
            {"name": "Public", "enabled": False},
        ]
    }
    body = json.dumps(
        {
            "task_id": task["id"],
            "status": "completed",
            "data": {**outcome, "job_id": rb_job["id"]},
            "agent_version": "0.1.0",
        }
    ).encode()
    assert (
        await client.post(
            f"/api/v1/agent/tasks/{task['id']}/result",
            content=body,
            headers=signed(creds, "POST", f"/api/v1/agent/tasks/{task['id']}/result", body),
        )
    ).status_code == 200
    finished = (await client.get(f"/api/v1/remediation/jobs/{rb_job['id']}")).json()
    assert finished["status"] == "rolled_back"
    original = (await client.get(f"/api/v1/remediation/jobs/{job['id']}")).json()
    assert original["rollback_job_id"] == rb_job["id"]


async def test_remediation_rejects_unknown_and_weakening_actions(app):
    client, _, _ = app
    for action in ("win.disable_firewall", "win.run_command", "win.disable_defender"):
        r = await client.post("/api/v1/remediation/preview", json={"action_id": action, "device_id": "dev_x"})
        assert r.status_code == 200 and r.json()["decision"]["allowed"] is False
    r = await client.post("/api/v1/remediation/preview", json={"action_id": "win.enable_uac", "device_id": "nope"})
    assert r.status_code == 200 and r.json()["decision"]["allowed"] is False  # unknown device: explained denial
    assert (await client.post("/api/v1/remediation/jobs", params={"approval_id": "nope"})).status_code == 404
    assert (await client.post("/api/v1/remediation/jobs", params={"approval_id": "nope"})).status_code == 404


# ----------------------------------------------------------------------- AI


async def test_ai_requires_configuration_and_settings_keep_secrets(app):
    client, application, _ = app
    r = await client.post("/api/v1/ai/chat", json={"question": "hi"})
    assert r.status_code == 409
    r = await client.put(
        "/api/v1/settings/ai",
        json={
            "default_provider": "openai_compatible",
            "openai_api_key": "sk-supersecretkey",
            "openai_model": "gpt-x",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["providers"]["openai_compatible"]["api_key_set"] is True and "sk-supersecretkey" not in r.text
    settings = (await client.get("/api/v1/settings")).json()
    assert "sk-supersecretkey" not in json.dumps(settings)
    stored = await application.state.storage.kv_get("settings")
    assert "sk-supersecretkey" not in json.dumps(stored), "API key must be encrypted at rest"
    r = await client.put("/api/v1/settings/ai", json={"default_provider": "anthropic"})
    assert r.status_code == 422  # key required


async def test_ai_chat_uses_evidence_and_persists_conversation(app):
    client, application, state = app
    _, finding, _ = await _remediable_device(client)
    state.ai = type("S", (), {"configured": True, "provider": None})()
    scripted = ScriptedAI(
        json.dumps(
            {
                "answer": "Enable the firewall profiles.",
                "cited_finding_ids": [finding["id"], "ghost"],
                "key_points": ["Use Set-NetFirewallProfile"],
            }
        ),
        json.dumps(
            {
                "items": [
                    {
                        "finding_id": finding["id"],
                        "priority_rank": 1,
                        "rationale": "exposed",
                        "effort": "low",
                        "risk_if_ignored": "high",
                    }
                ],
                "summary": "Fix it.",
            }
        ),
    )
    from cyberguardian.ai import AIService

    state.ai = AIService(scripted)  # type: ignore[arg-type]
    application.state.ai = state.ai
    r = await client.post(
        "/api/v1/ai/chat",
        json={"question": "What is the most important fix?", "finding_ids": [finding["id"]]},
    )
    assert r.status_code == 200, r.text
    answer = r.json()
    assert answer["cited_finding_ids"] == [finding["id"]] and answer["conversation_id"]
    assert any("unknown findings" in d for d in answer["disclaimers"])
    assert finding["id"] in json.dumps(scripted.calls[0]) and "ghost" not in json.dumps(scripted.calls[0])
    conv = (await client.get(f"/api/v1/ai/conversations/{answer['conversation_id']}")).json()
    assert len(conv["messages"]) == 2 and conv["title"].startswith("What is")
    r = await client.post("/api/v1/ai/prioritize")
    assert r.status_code == 200 and r.json()["items"][0]["finding_id"] == finding["id"]


async def test_ai_test_endpoint_reports_unreachable_provider(app):
    client, _, _ = app
    r = await client.post("/api/v1/ai/test", json={"provider": "ollama"})
    assert r.status_code == 200 and r.json()["ok"] is False
    r = await client.post("/api/v1/ai/test", json={"provider": "openai_compatible"})
    assert r.status_code == 200 and r.json()["ok"] is False and "API key" in r.json()["detail"]


# ------------------------------------------------------------------- reports


async def test_reports_generate_and_download(app):
    client, _, _ = app
    asset = (
        await client.post("/api/v1/assets", json={"type": "website", "name": "Site", "target": "site.example"})
    ).json()
    scan = (await client.post("/api/v1/scans", json={"asset_id": asset["id"]})).json()
    await _wait_scan(client, scan["id"])
    r = await client.post(
        "/api/v1/reports",
        json={
            "title": "Weekly Security Report",
            "scan_ids": [scan["id"]],
            "formats": ["markdown", "html", "json"],
        },
    )
    assert r.status_code == 201
    report = r.json()
    assert report["ai_summary_included"] is False and "content" not in report
    md = await client.get(f"/api/v1/reports/{report['id']}/download", params={"format": "markdown"})
    assert md.status_code == 200 and md.text.startswith("# Weekly Security Report") and "HSTS" in md.text
    html = await client.get(f"/api/v1/reports/{report['id']}/download", params={"format": "html"})
    assert "<!doctype html>" in html.text and html.headers["content-security-policy"].startswith("default-src 'none'")
    js = await client.get(f"/api/v1/reports/{report['id']}/download", params={"format": "json"})
    assert json.loads(js.text)["findings"][0]["severity"] == "high"
    assert (
        await client.post("/api/v1/reports", json={"title": "x", "scan_ids": ["nope"], "formats": ["markdown"]})
    ).status_code == 404
    assert (
        await client.post(
            "/api/v1/reports",
            json={
                "title": "x",
                "scan_ids": [scan["id"]],
                "formats": ["markdown"],
                "include_ai_summary": True,
            },
        )
    ).status_code == 409
    assert any(
        r["title"] == "Weekly Security Report" for r in (await client.get("/api/v1/dashboard")).json()["reports"]
    )


# ------------------------------------------------------ rate limit & demo


async def test_rate_limit_on_ai_group(tmp_path: Path):
    from cyberguardian.config import Settings

    settings = Settings(
        data_dir=tmp_path,
        api_token=TOKEN,
        ratelimit={"enabled": True, "per_minute_ai": 2, "per_minute_default": 100},
    )
    application = create_app(settings)
    async with (
        application.router.lifespan_context(application),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=application), base_url="http://testserver") as client,
    ):
        client.headers.update(AUTH)
        assert (await client.post("/api/v1/ai/chat", json={"question": "a"})).status_code == 409
        assert (await client.post("/api/v1/ai/chat", json={"question": "b"})).status_code == 409
        r = await client.post("/api/v1/ai/chat", json={"question": "c"})
        assert r.status_code == 429 and r.headers["retry-after"] == "10"
        assert (await client.get("/api/v1/assets")).status_code == 200  # other groups unaffected


async def test_demo_mode_seeds_labelled_data(tmp_path: Path):
    from cyberguardian.config import Settings

    settings = Settings(data_dir=tmp_path, api_token=TOKEN, demo_mode=True, ratelimit={"enabled": False})
    application = create_app(settings)
    async with (
        application.router.lifespan_context(application),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=application), base_url="http://testserver") as client,
    ):
        client.headers.update(AUTH)
        assets = (await client.get("/api/v1/assets")).json()
        assert (
            len(assets) == 2 and all(a["demo"] for a in assets) and all(a["name"].startswith("[DEMO]") for a in assets)
        )
        findings = (await client.get("/api/v1/findings")).json()
        assert findings and all(f["demo"] for f in findings)
        dash = (await client.get("/api/v1/dashboard")).json()
        assert dash["demo"] is True and dash["overall_score"] is not None
        devices = (await client.get("/api/v1/devices")).json()
        assert devices[0]["demo"] is True


async def test_system_status_has_no_secrets(app):
    client, _, _ = app
    r = await client.get("/api/v1/system/status")
    assert r.status_code == 200
    assert r.json()["storage"]["backend"] == "json" and TOKEN not in r.text
