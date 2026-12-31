"""SQLite storage: a single embedded database file, safe for multi-process use on one host.

Records are stored as JSON documents in per-collection tables with a few indexed
columns for filtering. The synchronous ``sqlite3`` driver is called off the event loop.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from cyberguardian.contracts.agent import AgentTask, Device, PairingChallenge
from cyberguardian.contracts.assets import Asset
from cyberguardian.contracts.findings import Finding, Scan
from cyberguardian.contracts.remediation import RemediationApproval, RemediationJob
from cyberguardian.contracts.reports import Conversation, Report
from cyberguardian.storage.json_store import COLLECTIONS

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT,
    scan_id TEXT,
    device_id TEXT,
    status TEXT,
    severity TEXT,
    kind TEXT,
    created_at TEXT,
    document TEXT NOT NULL,
    PRIMARY KEY (collection, id)
);
CREATE INDEX IF NOT EXISTS idx_records_asset ON records (collection, asset_id);
CREATE INDEX IF NOT EXISTS idx_records_scan ON records (collection, scan_id);
CREATE INDEX IF NOT EXISTS idx_records_device ON records (collection, device_id);
CREATE INDEX IF NOT EXISTS idx_records_status ON records (collection, status);
CREATE INDEX IF NOT EXISTS idx_records_created ON records (collection, created_at);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires_at REAL NOT NULL);
"""


class SqliteStorage:
    name = "sqlite"

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._conn: sqlite3.Connection | None = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------ lifecycle

    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)

        def open_() -> sqlite3.Connection:
            conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.executescript(SCHEMA)
            return conn

        async with self._lock:
            self._conn = await asyncio.to_thread(open_)

    async def close(self) -> None:
        async with self._lock:
            if self._conn is not None:
                await asyncio.to_thread(self._conn.close)
                self._conn = None

    async def health(self) -> dict[str, Any]:
        return {"backend": self.name, "path": str(self.path), **await self.stats()}

    # ------------------------------------------------------------------ core

    def _run(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        if self._conn is None:
            msg = "storage not initialised"
            raise RuntimeError(msg)
        cur = self._conn.execute(sql, params)
        rows = cur.fetchall()
        cur.close()
        return rows

    async def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        async with self._lock:
            await asyncio.to_thread(self._run, sql, params)

    async def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        async with self._lock:
            return await asyncio.to_thread(self._run, sql, params)

    @staticmethod
    def _indexed(collection: str, obj: Any) -> dict[str, Any]:
        return {
            "collection": collection,
            "id": obj.id,
            "asset_id": getattr(obj, "asset_id", None),
            "scan_id": getattr(obj, "scan_id", None),
            "device_id": getattr(obj, "device_id", None),
            "status": getattr(getattr(obj, "status", None), "value", None),
            "severity": getattr(getattr(obj, "severity", None), "value", None) if collection == "findings" else None,
            "kind": getattr(getattr(obj, "type", None), "value", None),
            "created_at": getattr(
                getattr(obj, "created_at", None)
                or getattr(obj, "detected_at", None)
                or getattr(obj, "paired_at", None)
                or getattr(obj, "approved_at", None)
                or getattr(obj, "generated_at", None),
                "isoformat",
                lambda: None,
            )(),
            "document": obj.model_dump_json(),
        }

    async def _put(self, collection: str, obj: Any) -> None:
        row = self._indexed(collection, obj)
        await self._exec(
            "INSERT INTO records (collection, id, asset_id, scan_id, device_id, status, severity, kind, created_at, document) VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(collection, id) DO UPDATE SET asset_id=excluded.asset_id, scan_id=excluded.scan_id, device_id=excluded.device_id, status=excluded.status, severity=excluded.severity, kind=excluded.kind, created_at=excluded.created_at, document=excluded.document",
            tuple(row.values()),
        )

    async def _get(self, collection: str, obj_id: str) -> Any | None:
        rows = await self._query("SELECT document FROM records WHERE collection=? AND id=?", (collection, obj_id))
        return COLLECTIONS[collection].model_validate_json(rows[0][0]) if rows else None

    async def _delete(self, collection: str, obj_id: str) -> None:
        await self._exec("DELETE FROM records WHERE collection=? AND id=?", (collection, obj_id))

    async def _all(
        self,
        collection: str,
        *,
        where: str = "",
        params: tuple[Any, ...] = (),
        order: str = "created_at DESC",
    ) -> list[Any]:
        sql = f"SELECT document FROM records WHERE collection=? {where} ORDER BY {order}"  # noqa: S608 - fragments are internal constants, values are bound  # nosec B608 - reviewed
        rows = await self._query(sql, (collection, *params))
        return [COLLECTIONS[collection].model_validate_json(r[0]) for r in rows]

    # --------------------------------------------------------------- assets

    async def list_assets(self) -> list[Asset]:
        return await self._all("assets")

    async def get_asset(self, asset_id: str) -> Asset | None:
        return await self._get("assets", asset_id)

    async def put_asset(self, asset: Asset) -> None:
        await self._put("assets", asset)

    async def delete_asset(self, asset_id: str) -> None:
        await self._exec(
            "DELETE FROM records WHERE (collection='assets' AND id=?) OR (collection IN ('scans','findings') AND asset_id=?)",
            (asset_id, asset_id),
        )

    # ----------------------------------------------------------------- scans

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
        clauses, params = [], []
        if asset_id:
            clauses.append("asset_id=?")
            params.append(asset_id)
        if scan_type:
            clauses.append("kind=?")
            params.append(scan_type)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        rows = await self._query(
            f"SELECT document FROM records WHERE collection='scans' {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",  # noqa: S608 - clause fragments are constants; all values are bound parameters  # nosec B608 - reviewed
            (*params, limit, offset),
        )
        return [Scan.model_validate_json(r[0]) for r in rows]

    async def delete_scan(self, scan_id: str) -> None:
        await self._exec(
            "DELETE FROM records WHERE (collection='scans' AND id=?) OR (collection='findings' AND scan_id=?)",
            (scan_id, scan_id),
        )

    # -------------------------------------------------------------- findings

    async def put_findings(self, findings: list[Finding]) -> None:
        for f in findings:
            await self._put("findings", f)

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
        clauses, params = [], []
        for col, val in (
            ("asset_id", asset_id),
            ("scan_id", scan_id),
            ("severity", severity),
            ("status", status),
        ):
            if val:
                clauses.append(f"{col}=?")
                params.append(val)
        if scanner:
            clauses.append("json_extract(document, '$.scanner')=?")
            params.append(scanner)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        rows = await self._query(
            f"SELECT document FROM records WHERE collection='findings' {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",  # noqa: S608 - clause fragments are constants; all values are bound parameters  # nosec B608 - reviewed
            (*params, limit, offset),
        )
        return [Finding.model_validate_json(r[0]) for r in rows]

    async def count_findings(self, *, asset_id: str | None = None, status: str | None = None) -> int:
        clauses, params = [], []
        if asset_id:
            clauses.append("asset_id=?")
            params.append(asset_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        rows = await self._query(
            f"SELECT COUNT(*) FROM records WHERE collection='findings' {where}",  # noqa: S608 - clause fragments are constants; values are bound  # nosec B608 - reviewed
            tuple(params),
        )
        return int(rows[0][0])

    async def update_finding(self, finding: Finding) -> None:
        await self._put("findings", finding)

    async def delete_findings(self, *, scan_id: str | None = None, asset_id: str | None = None) -> int:
        before = await self.count_findings(asset_id=asset_id)
        if scan_id and asset_id:
            await self._exec(
                "DELETE FROM records WHERE collection='findings' AND scan_id=? AND asset_id=?",
                (scan_id, asset_id),
            )
        elif scan_id:
            await self._exec("DELETE FROM records WHERE collection='findings' AND scan_id=?", (scan_id,))
        elif asset_id:
            await self._exec("DELETE FROM records WHERE collection='findings' AND asset_id=?", (asset_id,))
        else:
            return 0
        return before - await self.count_findings(asset_id=asset_id)

    # ------------------------------------------------------ devices/pairing

    async def list_devices(self) -> list[Device]:
        return await self._all("devices", order="created_at DESC")

    async def get_device(self, device_id: str) -> Device | None:
        return await self._get("devices", device_id)

    async def put_device(self, device: Device) -> None:
        await self._put("devices", device)

    async def delete_device(self, device_id: str) -> None:
        await self._exec("DELETE FROM records WHERE collection='devices' AND id=?", (device_id,))

    async def put_pairing(self, pairing: PairingChallenge) -> None:
        await self._put("pairings", pairing)

    async def get_pairing(self, pairing_id: str) -> PairingChallenge | None:
        return await self._get("pairings", pairing_id)

    async def list_pairings(self) -> list[PairingChallenge]:
        return await self._all("pairings")

    async def delete_pairing(self, pairing_id: str) -> None:
        await self._delete("pairings", pairing_id)

    # ----------------------------------------------------------------- tasks

    async def put_task(self, task: AgentTask) -> None:
        await self._put("tasks", task)

    async def get_task(self, task_id: str) -> AgentTask | None:
        return await self._get("tasks", task_id)

    async def list_tasks(
        self, *, device_id: str | None = None, status: str | None = None, limit: int = 100
    ) -> list[AgentTask]:
        clauses, params = [], []
        if device_id:
            clauses.append("device_id=?")
            params.append(device_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        return await self._all("tasks", where=where, params=tuple(params))

    async def delete_task(self, task_id: str) -> None:
        await self._delete("tasks", task_id)

    # ------------------------------------------------------------ remediation

    async def put_approval(self, approval: RemediationApproval) -> None:
        await self._put("approvals", approval)

    async def get_approval(self, approval_id: str) -> RemediationApproval | None:
        return await self._get("approvals", approval_id)

    async def list_approvals(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationApproval]:
        where, params = ("AND device_id=?", (device_id,)) if device_id else ("", ())
        return await self._all("approvals", where=where, params=params)

    async def put_job(self, job: RemediationJob) -> None:
        await self._put("jobs", job)

    async def get_job(self, job_id: str) -> RemediationJob | None:
        return await self._get("jobs", job_id)

    async def list_jobs(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationJob]:
        where, params = ("AND device_id=?", (device_id,)) if device_id else ("", ())
        return await self._all("jobs", where=where, params=params)

    # ---------------------------------------------------- reports/conversations

    async def put_report(self, report: Report) -> None:
        await self._put("reports", report)

    async def get_report(self, report_id: str) -> Report | None:
        return await self._get("reports", report_id)

    async def list_reports(self, *, limit: int = 50, offset: int = 0) -> list[Report]:
        rows = await self._query(
            "SELECT document FROM records WHERE collection='reports' ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [Report.model_validate_json(r[0]) for r in rows]

    async def delete_report(self, report_id: str) -> None:
        await self._delete("reports", report_id)

    async def put_conversation(self, conversation: Conversation) -> None:
        await self._put("conversations", conversation)

    async def get_conversation(self, conversation_id: str) -> Conversation | None:
        return await self._get("conversations", conversation_id)

    async def list_conversations(self, *, limit: int = 50) -> list[Conversation]:
        rows = await self._query(
            "SELECT document FROM records WHERE collection='conversations' ORDER BY created_at DESC LIMIT ?",
            (limit,),
        )
        return [Conversation.model_validate_json(r[0]) for r in rows]

    async def delete_conversation(self, conversation_id: str) -> None:
        await self._delete("conversations", conversation_id)

    # ----------------------------------------------------------------- kv/nonces

    async def kv_get(self, key: str) -> Any | None:
        rows = await self._query("SELECT value FROM kv WHERE key=?", (key,))
        return json.loads(rows[0][0]) if rows else None

    async def kv_put(self, key: str, value: Any) -> None:
        await self._exec(
            "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    async def kv_delete(self, key: str) -> None:
        await self._exec("DELETE FROM kv WHERE key=?", (key,))

    async def remember_nonce(self, nonce: str, ttl_seconds: int) -> bool:
        async with self._lock:
            now = time.time()
            self._conn.execute("DELETE FROM nonces WHERE expires_at < ?", (now,))  # type: ignore[union-attr]
            cur = self._conn.execute(  # type: ignore[union-attr]
                "INSERT OR IGNORE INTO nonces (nonce, expires_at) VALUES (?, ?)",
                (nonce, now + ttl_seconds),
            )
            inserted = cur.rowcount == 1
            cur.close()
            return inserted

    async def stats(self) -> dict[str, int]:
        rows = await self._query("SELECT collection, COUNT(*) FROM records GROUP BY collection")
        return {r[0]: int(r[1]) for r in rows}


__all__ = ["SCHEMA", "SqliteStorage"]
