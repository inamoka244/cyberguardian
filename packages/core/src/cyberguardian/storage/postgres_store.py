"""PostgreSQL storage for hosted multi-user deployments (optional extra ``cyberguardian[postgres]``)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from cyberguardian.contracts.agent import AgentTask
from cyberguardian.contracts.findings import Finding, Scan
from cyberguardian.contracts.remediation import RemediationApproval, RemediationJob
from cyberguardian.contracts.reports import Conversation, Report
from cyberguardian.storage.json_store import COLLECTIONS
from cyberguardian.storage.sqlite_store import SqliteStorage

SCHEMA_PG = """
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
    document JSONB NOT NULL,
    PRIMARY KEY (collection, id)
);
CREATE INDEX IF NOT EXISTS idx_records_asset ON records (collection, asset_id);
CREATE INDEX IF NOT EXISTS idx_records_scan ON records (collection, scan_id);
CREATE INDEX IF NOT EXISTS idx_records_device ON records (collection, device_id);
CREATE INDEX IF NOT EXISTS idx_records_status ON records (collection, status);
CREATE INDEX IF NOT EXISTS idx_records_created ON records (collection, created_at);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires_at DOUBLE PRECISION NOT NULL);
"""


class PostgresStorage(SqliteStorage):
    """Same queries as SQLite, executed through async psycopg."""

    name = "postgres"

    def __init__(self, dsn: str) -> None:
        super().__init__(Path(":memory:"))  # base initialisation is bypassed; we keep our own connection
        self.dsn = dsn
        self._pg: Any = None

    async def initialize(self) -> None:
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover - dependency guard
            msg = "PostgreSQL storage requires the 'postgres' extra: pip install cyberguardian-core[postgres]"
            raise RuntimeError(msg) from exc
        self._pg = await psycopg.AsyncConnection.connect(self.dsn, autocommit=True)
        async with self._pg.cursor() as cur:
            await cur.execute(SCHEMA_PG)

    async def close(self) -> None:
        if self._pg is not None:
            await self._pg.close()
            self._pg = None

    async def health(self) -> dict[str, Any]:
        return {"backend": self.name, **await self.stats()}

    # ------------------------------------------------------------- query core

    async def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        async with self._lock, self._pg.cursor() as cur:
            await cur.execute(sql.replace("?", "%s"), params)

    async def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        async with self._lock, self._pg.cursor() as cur:
            await cur.execute(sql.replace("?", "%s"), params)
            return [tuple(r) for r in await cur.fetchall()]

    async def _put(self, collection: str, obj: Any) -> None:
        row = self._indexed(collection, obj)
        # psycopg does not adapt dicts for %s placeholders; hand the JSON text to the ::jsonb cast.
        row["document"] = row["document"]
        await self._exec(
            "INSERT INTO records (collection, id, asset_id, scan_id, device_id, status, severity, kind, created_at, document) VALUES (?,?,?,?,?,?,?,?,?,%s::jsonb) "
            "ON CONFLICT (collection, id) DO UPDATE SET asset_id=EXCLUDED.asset_id, scan_id=EXCLUDED.scan_id, device_id=EXCLUDED.device_id, status=EXCLUDED.status, severity=EXCLUDED.severity, kind=EXCLUDED.kind, created_at=EXCLUDED.created_at, document=EXCLUDED.document",
            tuple(row.values()),
        )

    async def _get(self, collection: str, obj_id: str) -> Any | None:
        rows = await self._query("SELECT document FROM records WHERE collection=? AND id=?", (collection, obj_id))
        return COLLECTIONS[collection].model_validate(rows[0][0]) if rows else None

    async def _all(
        self,
        collection: str,
        *,
        where: str = "",
        params: tuple[Any, ...] = (),
        order: str = "created_at DESC",
    ) -> list[Any]:
        rows = await self._query(
            f"SELECT document FROM records WHERE collection=? {where} ORDER BY {order}",  # noqa: S608 - fragments are internal constants, values are bound  # nosec B608 - reviewed
            (collection, *params),
        )
        return [COLLECTIONS[collection].model_validate(r[0]) for r in rows]

    async def list_scans(
        self,
        *,
        asset_id: str | None = None,
        scan_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Scan]:
        items = await self._all("scans")
        if asset_id:
            items = [s for s in items if s.asset_id == asset_id]
        if scan_type:
            items = [s for s in items if s.type.value == scan_type]
        return items[offset : offset + limit]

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
                clauses.append(f"{col} = %s")
                params.append(val)
        if scanner:
            clauses.append("document->>'scanner' = %s")
            params.append(scanner)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        items = await self._all("findings", where=where, params=tuple(params))
        return items[offset : offset + limit]

    async def count_findings(self, *, asset_id: str | None = None, status: str | None = None) -> int:
        clauses, params = [], []
        if asset_id:
            clauses.append("asset_id = %s")
            params.append(asset_id)
        if status:
            clauses.append("status = %s")
            params.append(status)
        where = ("AND " + " AND ".join(clauses)) if clauses else ""
        rows = await self._query(
            f"SELECT COUNT(*) FROM records WHERE collection='findings' {where}",  # noqa: S608 - clause fragments are constants; values are bound  # nosec B608 - reviewed
            tuple(params),
        )
        return int(rows[0][0])

    async def list_tasks(
        self, *, device_id: str | None = None, status: str | None = None, limit: int = 100
    ) -> list[AgentTask]:
        where = "AND device_id = %s" if device_id else ""
        params: tuple[Any, ...] = (device_id,) if device_id else ()
        if status:
            where += " AND status = %s"
            params = (*params, status)
        return (await self._all("tasks", where=where, params=params))[:limit]

    async def list_approvals(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationApproval]:
        where = "AND device_id = %s" if device_id else ""
        params: tuple[Any, ...] = (device_id,) if device_id else ()
        return (await self._all("approvals", where=where, params=params))[:limit]

    async def list_jobs(self, *, device_id: str | None = None, limit: int = 100) -> list[RemediationJob]:
        where = "AND device_id = %s" if device_id else ""
        params: tuple[Any, ...] = (device_id,) if device_id else ()
        return (await self._all("jobs", where=where, params=params))[:limit]

    async def list_reports(self, *, limit: int = 50, offset: int = 0) -> list[Report]:
        items = await self._all("reports")
        return items[offset : offset + limit]

    async def list_conversations(self, *, limit: int = 50) -> list[Conversation]:
        return (await self._all("conversations"))[:limit]

    async def kv_get(self, key: str) -> Any | None:
        rows = await self._query("SELECT value FROM kv WHERE key=?", (key,))
        return rows[0][0] if rows else None

    async def kv_put(self, key: str, value: Any) -> None:
        await self._exec(
            "INSERT INTO kv (key, value) VALUES (?, %s::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (key, json.dumps(value)),
        )

    async def remember_nonce(self, nonce: str, ttl_seconds: int) -> bool:
        async with self._lock:
            now = time.time()
            async with self._pg.cursor() as cur:
                await cur.execute("DELETE FROM nonces WHERE expires_at < %s", (now,))
                await cur.execute(
                    "INSERT INTO nonces (nonce, expires_at) VALUES (%s, %s) ON CONFLICT (nonce) DO NOTHING",
                    (nonce, now + ttl_seconds),
                )
                return int(cur.rowcount) == 1


__all__ = ["SCHEMA_PG", "PostgresStorage"]
