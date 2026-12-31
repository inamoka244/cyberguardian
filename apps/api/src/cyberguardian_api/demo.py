"""Demo workspace: clearly labelled example data, only when ``CYBERGUARDIAN_DEMO_MODE=true``.

Every record carries ``demo=true`` and asset names start with ``[DEMO]``. The UI shows a
persistent banner while any demo record exists. Nothing here is presented as a real scan.
"""

from __future__ import annotations

import json
from pathlib import Path

from cyberguardian.collectors import evaluate
from cyberguardian.contracts import Scan, ScanStatus, ScanType, utcnow
from cyberguardian.contracts.agent import Device, DeviceInfo
from cyberguardian.contracts.assets import Asset, AssetType
from cyberguardian.rules.scoring import score_results
from cyberguardian_api.services import AppState, findings_from_results, open_severity_counts

HERE = Path(__file__).parent / "fixtures"


async def seed_demo(state: AppState) -> None:
    raw = json.loads((HERE / "demo_website_results.json").read_text())
    raw_device = json.loads((HERE / "demo_device_payload.json").read_text())
    storage = state.storage
    await storage.kv_put("demo_enabled", True)

    # Website asset from recorded (real-shaped) results.
    site = Asset(
        type=AssetType.WEBSITE,
        name="[DEMO] Corporate website",
        target="demo.example.com",
        demo=True,
    )
    await storage.put_asset(site)
    site_scan = Scan(
        type=ScanType.WEBSITE,
        asset_id=site.id,
        target=site.target,
        status=ScanStatus.COMPLETED,
        demo=True,
        finished_at=utcnow(),
        started_at=utcnow(),
    )
    from cyberguardian.contracts.checks import CheckResult

    results = [CheckResult.model_validate(r) for r in raw]
    site_scan.results = [r.model_dump(mode="json") for r in results]
    site_scan.summary = score_results(results)
    await storage.put_scan(site_scan)
    site_findings = findings_from_results(results, scan=site_scan, asset=site, demo=True)
    await storage.put_findings(site_findings)
    site.latest_score = site_scan.summary.score
    site.latest_grade = site_scan.summary.grade
    site.last_scan_id = site_scan.id
    site.open_findings = open_severity_counts(site_findings)
    await storage.put_asset(site)

    # Device asset from a recorded collector payload.
    device = Device(
        id="dev_demo0001",
        name="[DEMO] Laptop - Alice",
        hostname="DEMO-LAPTOP",
        info=DeviceInfo(
            hostname="DEMO-LAPTOP",
            os_name="Windows 11 Pro",
            os_version="10.0.26100",
            os_build="26100",
        ),
        agent_version="0.1.0",
        is_admin=True,
        token_hash="0" * 64,
        demo=True,
        last_seen=utcnow(),
    )
    await storage.put_device(device)
    dev_asset = Asset(type=AssetType.DEVICE, name=device.name, target=device.id, demo=True)
    await storage.put_asset(dev_asset)
    dev_results = evaluate(raw_device)
    dev_scan = Scan(
        type=ScanType.DEVICE,
        asset_id=dev_asset.id,
        target=device.id,
        status=ScanStatus.COMPLETED,
        demo=True,
        device_id=device.id,
        finished_at=utcnow(),
        started_at=utcnow(),
    )
    dev_scan.results = [r.model_dump(mode="json") for r in dev_results]
    dev_scan.summary = score_results(dev_results)
    await storage.put_scan(dev_scan)
    dev_findings = findings_from_results(dev_results, scan=dev_scan, asset=dev_asset, demo=True)
    await storage.put_findings(dev_findings)
    dev_asset.latest_score = dev_scan.summary.score
    dev_asset.latest_grade = dev_scan.summary.grade
    dev_asset.last_scan_id = dev_scan.id
    dev_asset.open_findings = open_severity_counts(dev_findings)
    await storage.put_asset(dev_asset)


__all__ = ["seed_demo"]
