"""OSV.dev advisory lookup for exact dependency versions.

Only ``(ecosystem, name, version)`` tuples are sent — never source code, file paths or
repository names. Set ``CYBERGUARDIAN_OSV_ENABLED=false`` to disable the lookup entirely.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

import httpx

from cyberguardian.contracts.enums import Severity
from cyberguardian.github.cvss import score_from_vector
from cyberguardian.github.manifests import Dependency

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 100

GHSA_TO_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


@dataclass(frozen=True)
class Advisory:
    id: str
    summary: str
    severity: Severity
    fixed_versions: list[str]
    url: str


@dataclass(frozen=True)
class VulnerableDependency:
    dependency: Dependency
    advisories: list[Advisory]


def severity_from_advisory(vuln: dict[str, Any]) -> Severity:
    """Map an OSV record to a CyberGuardian severity: GitHub advisory label first, CVSS second."""
    sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(sev, str) and sev.upper() in GHSA_TO_SEVERITY:
        return GHSA_TO_SEVERITY[sev.upper()]
    best = 0.0
    candidates: list[Any] = [item.get("score") for item in vuln.get("severity") or []]
    cvss = (vuln.get("database_specific") or {}).get("cvss")
    if isinstance(cvss, dict):
        candidates.append(cvss.get("score") or cvss.get("vectorString"))
    elif isinstance(cvss, str):
        candidates.append(cvss)
    for cand in candidates:
        if not isinstance(cand, str):
            continue
        if cand.startswith("CVSS:"):
            best = max(best, score_from_vector(cand) or 0.0)
        else:
            try:
                best = max(best, float(cand))
            except ValueError:
                continue
    if best >= 9.0:
        return Severity.CRITICAL
    if best >= 7.0:
        return Severity.HIGH
    if best >= 1.0:
        return Severity.MEDIUM
    return Severity.MEDIUM  # unknown severity: surface it rather than hide it


class OsvClient:
    def __init__(
        self,
        *,
        timeout: float = 20.0,
        base_url: str = "https://api.osv.dev/v1",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self.timeout = timeout
        self.calls = 0

    def http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout, transport=self._transport)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def query_batch(self, deps: list[Dependency]) -> dict[int, list[str]]:
        """Return ``{index_in_deps: [advisory ids]}``."""
        found: dict[int, list[str]] = {}
        for start in range(0, len(deps), BATCH_SIZE):
            chunk = deps[start : start + BATCH_SIZE]
            body = {
                "queries": [
                    {"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version} for d in chunk
                ]
            }
            self.calls += 1
            resp = await self.http().post(f"{self.base_url}/querybatch", json=body)
            if resp.status_code >= 500:
                msg = f"OSV returned HTTP {resp.status_code}"
                raise OsvError(msg)
            if resp.status_code >= 400:
                msg = f"OSV rejected the query (HTTP {resp.status_code})"
                raise OsvError(msg)
            results = resp.json().get("results", [])
            for i, result in enumerate(results):
                ids = [v.get("id") for v in result.get("vulns", []) if v.get("id")]
                if ids:
                    found[start + i] = ids
        return found

    async def get_advisory(self, advisory_id: str) -> Advisory | None:
        self.calls += 1
        resp = await self.http().get(f"{self.base_url}/vulns/{advisory_id}")
        if resp.status_code != 200:
            return None
        vuln = resp.json()
        fixed: list[str] = []
        for affected in vuln.get("affected", []):
            for r in affected.get("ranges") or []:
                for ev in r.get("events", []):
                    if "fixed" in ev:
                        fixed.append(ev["fixed"])
        aliases = vuln.get("aliases") or []
        display_id = next((a for a in aliases if a.startswith("GHSA-")), advisory_id)
        return Advisory(
            id=display_id,
            summary=(vuln.get("summary") or vuln.get("details") or "")[:300],
            severity=severity_from_advisory(vuln),
            fixed_versions=sorted(set(fixed))[:5],
            url=f"https://osv.dev/vulnerability/{advisory_id}",
        )

    async def find_vulnerabilities(
        self, deps: list[Dependency], *, max_advisory_details: int = 40
    ) -> list[VulnerableDependency]:
        if not deps:
            return []
        ids_by_index = await self.query_batch(deps)
        unique_ids = sorted({i for ids in ids_by_index.values() for i in ids})[:max_advisory_details]
        advisories = await asyncio.gather(*(self.get_advisory(i) for i in unique_ids))
        {a.id: a for a in advisories if a is not None}
        # advisories are keyed by GHSA alias when present; keep a map from raw id too
        raw_by_id: dict[str, Advisory] = {}
        for raw_id, adv in zip(unique_ids, advisories, strict=True):
            if adv is not None:
                raw_by_id[raw_id] = adv
        out: list[VulnerableDependency] = []
        for idx in sorted(ids_by_index):
            advs = [raw_by_id[i] for i in ids_by_index[idx] if i in raw_by_id]
            if advs:
                out.append(VulnerableDependency(deps[idx], advs))
        return out


class OsvError(Exception):
    pass


__all__ = ["Advisory", "OsvClient", "OsvError", "VulnerableDependency", "severity_from_advisory"]
