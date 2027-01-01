"""Storage conformance tests: every backend must behave identically."""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cyberguardian.config import Settings
from cyberguardian.contracts import (
    Asset,
    AssetType,
    Confidence,
    Device,
    DeviceInfo,
    Finding,
    FindingStatus,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
    utcnow,
)
from cyberguardian.storage import JsonFileStorage, SqliteStorage, StorageBackend, build_storage


def make_asset(n: int = 1) -> Asset:
    return Asset(type=AssetType.WEBSITE, name=f"Site {n}", target=f"site{n}.example")


def make_scan(asset_id: str, n: int = 1) -> Scan:
    return Scan(
        type=ScanType.WEBSITE,
        asset_id=asset_id,
        target=f"site{n}.example",
        status=ScanStatus.COMPLETED,
        results=[{"check_id": "web.headers.hsts", "status": "fail", "severity": "high"}],
    )


def make_finding(
    scan: Asset,
    asset: Asset,
    sev: Severity = Severity.HIGH,
    status: FindingStatus = FindingStatus.OPEN,
) -> Finding:
    return Finding(
        asset_id=asset.id,
        asset_label=asset.name,
        asset_type="website",
        scanner="website",
        scan_id=scan.id,
        check_id="web.headers.hsts",
        title="HSTS missing",
        description="d",
        severity=sev,
        confidence=Confidence.HIGH,
        status=status,
    )


PG_DSN = os.environ.get("CYBERGUARDIAN_TEST_POSTGRES_DSN")
BACKENDS = ["json", "sqlite"] + (["postgres"] if PG_DSN else [])


@pytest.fixture(params=BACKENDS)
async def store(request: pytest.FixtureRequest) -> Any:
    tmp = Path(tempfile.mkdtemp())
    if request.param == "json":
        s: Any = JsonFileStorage(tmp)
    elif request.param == "sqlite":
        s = SqliteStorage(tmp / "test.db")
    else:
        from cyberguardian.storage.postgres_store import PostgresStorage

        s = PostgresStorage(PG_DSN)  # type: ignore[arg-type]
    await s.initialize()
    if request.param == "postgres":
        async with s._pg.cursor() as cur:
            await cur.execute("TRUNCATE records, kv, nonces")
    yield s
    await s.close()


async def test_storage_round_trip_assets_scans_findings(store: StorageBackend):
    asset = make_asset()
    await store.put_asset(asset)
    assert (await store.get_asset(asset.id)).name == "Site 1"
    scan = make_scan(asset.id)
    await store.put_scan(scan)
    assert (await store.get_scan(scan.id)).results[0]["check_id"] == "web.headers.hsts"
    findings = [
        make_finding(scan, asset, Severity.HIGH),
        make_finding(scan, asset, Severity.LOW),
        make_finding(scan, asset, Severity.CRITICAL, FindingStatus.RESOLVED),
    ]
    await store.put_findings(findings)
    assert await store.count_findings(asset_id=asset.id) == 3
    assert await store.count_findings(asset_id=asset.id, status="open") == 2
    got = await store.list_findings(asset_id=asset.id, severity="critical")
    assert len(got) == 1 and got[0].status is FindingStatus.RESOLVED
    assert len(await store.list_findings(scan_id=scan.id, status="open")) == 2
    assert len(await store.list_findings(scanner="website", limit=1)) == 1
    f = await store.get_finding(findings[0].id)
    f.status = FindingStatus.ACCEPTED_RISK
    f.status_note = "accepted by owner"
    await store.update_finding(f)
    assert (await store.get_finding(f.id)).status is FindingStatus.ACCEPTED_RISK
    assert await store.delete_findings(scan_id=scan.id) == 3
    assert await store.count_findings() == 0


async def test_delete_asset_cascades(store: StorageBackend):
    asset = make_asset(2)
    await store.put_asset(asset)
    scan = make_scan(asset.id, 2)
    await store.put_scan(scan)
    await store.put_findings([make_finding(scan, asset)])
    await store.delete_asset(asset.id)
    assert await store.get_asset(asset.id) is None
    assert await store.get_scan(scan.id) is None
    assert await store.count_findings(asset_id=asset.id) == 0


async def test_delete_scan_removes_findings(store: StorageBackend):
    asset = make_asset(3)
    await store.put_asset(asset)
    scan = make_scan(asset.id, 3)
    await store.put_scan(scan)
    await store.put_findings([make_finding(scan, asset)])
    await store.delete_scan(scan.id)
    assert await store.get_scan(scan.id) is None and await store.count_findings() == 0


async def test_devices_pairings_tasks(store: StorageBackend):
    dev = Device(
        id="dev_1",
        name="PC",
        hostname="PC",
        info=DeviceInfo(hostname="PC"),
        agent_version="0.1.0",
        token_hash="h" * 64,
        paired_at=utcnow(),
    )
    await store.put_device(dev)
    listed = await store.list_devices()
    assert len(listed) == 1 and listed[0].id == "dev_1" and listed[0].token_hash == "h" * 64
    assert "token_hash" not in listed[0].public()
    from cyberguardian.contracts import AgentTask, AgentTaskKind, PairingChallenge

    pairing = PairingChallenge(id="pair_0001", code_hash="c" * 64, expires_at=utcnow() + timedelta(minutes=5))
    await store.put_pairing(pairing)
    assert (await store.get_pairing("pair_0001")).code_hash == "c" * 64
    assert len(await store.list_pairings()) == 1
    task = AgentTask(
        id="task_1",
        device_id="dev_1",
        kind=AgentTaskKind.SCAN,
        expires_at=utcnow() + timedelta(hours=1),
    )
    await store.put_task(task)
    assert [t.id for t in await store.list_tasks(device_id="dev_1")] == ["task_1"]
    await store.delete_pairing("pair_0001")
    await store.delete_task("task_1")
    await store.delete_device("dev_1")
    assert await store.list_devices() == [] and await store.list_pairings() == [] and await store.list_tasks() == []


async def test_replay_protection_nonces(store: StorageBackend):
    assert await store.remember_nonce("n1", 60) is True
    assert await store.remember_nonce("n1", 60) is False
    assert await store.remember_nonce("n2", 60) is True


async def test_kv_and_health(store: StorageBackend):
    await store.kv_put("settings", {"a": 1})
    assert await store.kv_get("settings") == {"a": 1}
    await store.kv_put("settings", {"a": 2})
    assert await store.kv_get("settings") == {"a": 2}
    await store.kv_delete("settings")
    assert await store.kv_get("settings") is None
    health = await store.health()
    assert health["backend"] == store.name


async def test_reports_and_conversations(store: StorageBackend):
    from cyberguardian.contracts import ChatMessage, Conversation, Report

    r = Report(
        title="Q1",
        scan_ids=["s1"],
        formats=["markdown"],
        content={"markdown": "# hi"},
        generated_at=datetime.now(UTC),
    )
    await store.put_report(r)
    assert (await store.get_report(r.id)).title == "Q1"
    assert len(await store.list_reports()) == 1
    c = Conversation(title="Chat", messages=[ChatMessage(role="user", content="hi")])
    await store.put_conversation(c)
    assert len(await store.list_conversations()) == 1
    await store.delete_report(r.id)
    await store.delete_conversation(c.id)
    assert await store.list_reports() == [] and await store.list_conversations() == []


async def test_persistence_across_reopen(tmp_path: Path):
    s = JsonFileStorage(tmp_path)
    await s.initialize()
    asset = make_asset()
    await s.put_asset(asset)
    await s.close()
    s2 = JsonFileStorage(tmp_path)
    await s2.initialize()
    assert (await s2.get_asset(asset.id)).name == "Site 1"
    files = sorted(p.name for p in tmp_path.iterdir())
    assert "assets.json" in files
    mode = (tmp_path / "assets.json").stat().st_mode & 0o777
    assert mode == 0o600


def test_build_storage_from_settings(tmp_path: Path):
    s = Settings(data_dir=tmp_path)
    assert isinstance(build_storage(s), JsonFileStorage)
    s2 = Settings(data_dir=tmp_path, storage={"backend": "sqlite"})
    st = build_storage(s2)
    assert isinstance(st, SqliteStorage) and st.path == tmp_path / "cyberguardian.db"


@pytest.mark.network
@pytest.mark.skipif(
    os.environ.get("CYBERGUARDIAN_TEST_POSTGRES_DSN") is None,
    reason="set CYBERGUARDIAN_TEST_POSTGRES_DSN to run",
)
async def test_postgres_backend_conformance():
    from cyberguardian.storage.postgres_store import PostgresStorage

    s = PostgresStorage(os.environ["CYBERGUARDIAN_TEST_POSTGRES_DSN"])
    await s.initialize()
    try:
        async with s._pg.cursor() as cur:
            await cur.execute("TRUNCATE records, kv, nonces")
        asset = make_asset()
        await s.put_asset(asset)
        assert (await s.get_asset(asset.id)).name == "Site 1"
        scan = make_scan(asset.id)
        await s.put_scan(scan)
        await s.put_findings([make_finding(scan, asset)])
        assert await s.count_findings(asset_id=asset.id) == 1
        assert await s.remember_nonce("pg1", 60) is True and await s.remember_nonce("pg1", 60) is False
        await s.kv_put("k", {"x": [1, 2]})
        assert await s.kv_get("k") == {"x": [1, 2]}
    finally:
        await s.close()
