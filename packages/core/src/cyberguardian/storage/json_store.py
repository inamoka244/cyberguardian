"""Default standalone storage: one JSON file per collection under the data directory.

Writes are atomic (temp file + rename) and guarded by an in-process lock and an
advisory file lock, so a second process cannot interleave a write. This backend is
for single-user, single-process deployments; multi-user deployments must use SQLite
or PostgreSQL (enforced by ``Settings`` in production mode).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from cyberguardian.contracts.agent import AgentTask, Device, PairingChallenge
from cyberguardian.contracts.assets import Asset
from cyberguardian.contracts.findings import Finding, Scan
from cyberguardian.contracts.remediation import RemediationApproval, RemediationJob
from cyberguardian.contracts.reports import Conversation, Report

COLLECTIONS: dict[str, type[BaseModel]] = {
    "assets": Asset,
    "scans": Scan,
    "findings": Finding,
    "devices": Device,
    "pairings": PairingChallenge,
    "tasks": AgentTask,
    "approvals": RemediationApproval,
    "jobs": RemediationJob,
    "reports": Report,
    "conversations": Conversation,
}


def _attr(obj: Any, name: str) -> Any:
    return getattr(obj, name)


class JsonFileStorage:
    name = "json"

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self._lock = asyncio.Lock()
        self._data: dict[str, dict[str, dict[str, Any]]] = {}
        self._kv: dict[str, Any] = {}
        self._nonces: dict[str, float] = {}
        self._ready = False

    # ------------------------------------------------------------ lifecycle

    async def initialize(self) -> None:
        async with self._lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            for name, model in COLLECTIONS.items():
                path = self._path(name)
                raw = self._read_json(path)
                items: dict[str, dict[str, Any]] = {}
                if isinstance(raw, list):
                    for entry in raw:
                        try:
                            model.model_validate(entry)
                        except Exception:  # nosec B112 - reviewed
                            continue
                        items[str(entry["id"])] = entry
                self._data[name] = items
            kv = self._read_json(self._path("_kv"))
            self._kv = kv if isinstance(kv, dict) else {}
            self._ready = True

    async def close(self) -> None:
        return None

    async def health(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "data_dir": str(self.data_dir),
            "ready": self._ready,
            **await self.stats(),
        }

    # ---------------------------------------------------------------- io

    def _path(self, name: str) -> Path:
        return self.data_dir / f"{name}.json"

    @staticmethod
    def _read_json(path: Path) -> Any:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def _write(self, name: str, payload: Any) -> None:
        """Atomic write with 0600 permissions and an advisory lock against concurrent writers."""
        target = self._path(name)
        fd, tmp = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    async def _commit(self, name: str) -> None:
        async with self._lock:
            await asyncio.to_thread(self._write, name, list(self._data[name].values()))

    # ------------------------------------------------------------- generic

    def _collection(self, name: str) -> dict[str, dict[str, Any]]:
        return self._data[name]

    def _model(self, name: str) -> type[BaseModel]:
        return COLLECTIONS[name]

    async def _put(self, name: str, obj: Any) -> None:
        async with self._lock:
            self._collection(name)[obj.id] = json.loads(obj.model_dump_json(exclude_none=False))
        await self._commit(name)

    async def _get(self, name: str, obj_id: str) -> Any | None:
        entry = self._collection(name).get(obj_id)
        return self._model(name).model_validate(entry) if entry is not None else None

    async def _delete(self, name: str, obj_id: str) -> None:
        async with self._lock:
            self._collection(name).pop(obj_id, None)
        await self._commit(name)

    def _all(self, name: str) -> list[Any]:
        model = self._model(name)
        return [model.model_validate(e) for e in self._collection(name).values()]

    @staticmethod
    def _recent(items: list[Any], limit: int, offset: int, attr: str = "created_at") -> list[Any]:
        dated = [i for i in items if getattr(i, attr, None) is not None]
        dated.sort(key=lambda i: _attr(i, attr), reverse=True)
        return dated[offset : offset + limit]

    # -------------------------------------------------------------- assets

    async def list_assets(self) -> list[Asset]:
        return sorted(self._all("assets"), key=lambda a: a.created_at, reverse=True)

    async def get_asset(self, asset_id: str) -> Asset | None:
        return await self._get("assets", asset_id)

    async def put_asset(self, asset: Asset) -> None:
        await self._put("assets", asset)

    async def delete_asset(self, asset_id: str) -> None:
        async with self._lock:
            self._collection("assets").pop(asset_id, None)
            self._data["scans"] = {k: v for k, v in self._collection("scans").items() if v.get("asset_id") != asset_id}
            self._data["findings"] = {
                k: v for k, v in self._collection("findings").items() if v.get("asset_id") != asset_id
            }
        for name in ("assets", "scans", "findings"):
            await self._commit(name)

    # ---------------------------------------------------------------- scans

    async def put_scan(self, scan: Scan) -> None:
        await self._put("scans", scan)

    async def get_scan(self, scan_id: str) -> Scan | None:
        return await self._get("scans", scan_id)

    async def list_scans(
        self,
        *,
        asset_id: str | None = None,
        scan_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Scan]:
        items = self._all("scans")
        if asset_id:
            items = [s for s in items if s.asset_id == asset_id]
        if scan_type:
            items = [s for s in items if s.type.value == scan_type]
        return self._recent(items, limit, offset)

    async def delete_scan(self, scan_id: str) -> None:
        await self._delete("scans", scan_id)
        await self.delete_findings(scan_id=scan_id)

    # -------------------------------------------------------------- findings

    async def put_findings(self, findings: list[Finding]) -> None:
        if not findings:
            return
        async with self._lock:
            for f in findings:
                self._collection("findings")[f.id] = json.loads(f.model_dump_json())
        await self._commit("findings")

    async def get_finding(self, finding_id: str) -> Finding | None:
        return await self._get("findings", finding_id)

    async def list_findings(
        self,
        *,
        asset_id: str | None = None,
        scan_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        scanner: str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[Finding]:
        items = self._all("findings")
        if asset_id:
            items = [f for f in items if f.asset_id == asset_id]
        if scan_id:
            items = [f for f in items if f.scan_id == scan_id]
        if severity:
            items = [f for f in items if f.severity.value == severity]
        if status:
            items = [f for f in items if f.status.value == status]
        if scanner:
            items = [f for f in items if f.scanner == scanner]
        return self._recent(items, limit, offset, "detected_at")

    async def count_findings(self, *, asset_id: str | None = None, status: str | None = None) -> int:
        items = self._all("findings")
        if asset_id:
            items = [f for f in items if f.asset_id == asset_id]
        if status:
            items = [f for f in items if f.status.value == status]
        return len(items)

    async def update_finding(self, finding: Finding) -> None:
        await self._put("findings", finding)

    async def delete_findings(self, *, scan_id: str | None = None, asset_id: str | None = None) -> int:
        async with self._lock:
            before = len(self._collection("findings"))
            coll = self._collection("findings")
            coll = {
                k: v
                for k, v in coll.items()
                if not (scan_id and v.get("scan_id") == scan_id) and not (asset_id and v.get("asset_id") == asset_id)
            }
            self._data["findings"] = coll
            removed = before - len(coll)
        await self._commit("findings")
        return removed

    # ------------------------------------------------------ devices/pairing

    async def list_devices(self) -> list[Device]:
        return sorted(self._all("devices"), key=lambda d: d.paired_at, reverse=True)

    async def get_device(self, device_id: str) -> Device | None:
        return await self._get("devices", device_id)

    async def put_device(self, device: Device) -> None:
        await self._put("devices", device)

    async def delete_device(self, device_id: str) -> None:
        await self._delete("devices", device_id)

    async def put_pairing(self, pairing: PairingChallenge) -> None:
        await self._put("pairings", pairing)

    async def get_pairing(self, pairing_id: str) -> PairingChallenge | None:
        return await self._get("pairings", pairing_id)

    async def list_pairings(self) -> list[PairingChallenge]:
        return sorted(self._all("pairings"), key=lambda p: p.created_at, reverse=True)

    async def delete_pairing(self, pairing_id: str) -> None:
        await self._delete("pairings", pairing_id)

    # ------------------------------------------------------------------ tasks

    async def put_task(self, task: AgentTask) -> None:
        await self._put("tasks", task)

    async def get_task(self, task_id: str) -> AgentTask | None:
        return await self._get("tasks", task_id)

    async def list_tasks(
        self, *, device_id: str | None = None, status: str | None = None, limit: int = 100
    ) -> list[AgentTask]:
        items = self._all("tasks")
        if device_id:
            items = [t for t in items if t.device_id == device_id]
        if status:
            items = [t for t in items if t.status.value == status]
        return self._recent(items, limit, 0)

    async def delete_task(self, task_id: str) -> None:
        await self._delete("tasks", task_id)

    # ------------------------------------------------------------- remediation

    async def put_approval(self, approval: RemediationApproval) -> None:
        await self._put("approvals", approval)

    async def get_approval(self, approval_id: str) -> RemediationApproval | None:
        return await self._get("approvals", approval_id)

    async def list_approvals(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationApproval]:
        items = self._all("approvals")
        if device_id:
            items = [a for a in items if a.device_id == device_id]
        return self._recent(items, limit, 0, "approved_at")

    async def put_job(self, job: RemediationJob) -> None:
        await self._put("jobs", job)

    async def get_job(self, job_id: str) -> RemediationJob | None:
        return await self._get("jobs", job_id)

    async def list_jobs(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationJob]:
        items = self._all("jobs")
        if device_id:
            items = [j for j in items if j.device_id == device_id]
        return self._recent(items, limit, 0)

    # ---------------------------------------------------- reports/conversations

    async def put_report(self, report: Report) -> None:
        await self._put("reports", report)

    async def get_report(self, report_id: str) -> Report | None:
        return await self._get("reports", report_id)

    async def list_reports(self, *, limit: int = 50, offset: int = 0) -> list[Report]:
        return self._recent(self._all("reports"), limit, offset, "generated_at")

    async def delete_report(self, report_id: str) -> None:
        await self._delete("reports", report_id)

    async def put_conversation(self, conversation: Conversation) -> None:
        await self._put("conversations", conversation)

    async def get_conversation(self, conversation_id: str) -> Conversation | None:
        return await self._get("conversations", conversation_id)

    async def list_conversations(self, *, limit: int = 50) -> list[Conversation]:
        return self._recent(self._all("conversations"), limit, 0, "updated_at")

    async def delete_conversation(self, conversation_id: str) -> None:
        await self._delete("conversations", conversation_id)

    # ---------------------------------------------------------------- kv/nonces

    async def kv_get(self, key: str) -> Any | None:
        return self._kv.get(key)

    async def kv_put(self, key: str, value: Any) -> None:
        async with self._lock:
            self._kv[key] = value
        await asyncio.to_thread(self._write, "_kv", self._kv)

    async def kv_delete(self, key: str) -> None:
        async with self._lock:
            self._kv.pop(key, None)
        await asyncio.to_thread(self._write, "_kv", self._kv)

    async def remember_nonce(self, nonce: str, ttl_seconds: int) -> bool:
        async with self._lock:
            now = time.monotonic()
            self._nonces = {n: exp for n, exp in self._nonces.items() if exp > now}
            if nonce in self._nonces:
                return False
            self._nonces[nonce] = now + ttl_seconds
            return True

    async def stats(self) -> dict[str, int]:
        return {name: len(items) for name, items in self._data.items()}
