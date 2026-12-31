"""DNS lookup helper used by the website scanner (SPF, DMARC, DKIM, CAA, MX)."""

from __future__ import annotations

from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver


class DnsQuerier(Protocol):
    async def query(self, name: str, rdtype: str) -> list[str]: ...


class SystemDnsQuerier:
    """Resolves through the system resolver with a strict per-query timeout."""

    def __init__(self, timeout: float = 4.0, nameservers: list[str] | None = None) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    async def query(self, name: str, rdtype: str) -> list[str]:
        try:
            answer = await self._resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.exception.Timeout,
            dns.resolver.NoNameservers,
        ):
            return []
        values: list[str] = []
        rrsets = getattr(answer, "rrsets", None)
        if rrsets:
            for rrset in rrsets:
                values.extend(_stringify(rr, rdtype) for rr in rrset)
            return values
        return [_stringify(rr, rdtype) for rr in answer]


def _stringify(rr: object, rdtype: str) -> str:
    if rdtype == "TXT":
        chunks = getattr(rr, "strings", None)
        if chunks is not None:
            return b"".join(c for c in chunks if isinstance(c, bytes)).decode("utf-8", errors="replace")
    if rdtype == "MX":
        return f"{getattr(rr, 'preference', '?')} {getattr(rr, 'exchange', rr)}"
    if rdtype == "CAA":
        flags = getattr(rr, "flags", 0)
        tag = getattr(rr, "tag", "")
        value = getattr(rr, "value", "")
        return f'{"critical " if flags else ""}{tag} "{value}"'.strip()
    target = getattr(rr, "target", None) or getattr(rr, "address", None)
    return str(target) if target is not None else str(rr)


__all__ = ["DnsQuerier", "SystemDnsQuerier"]
