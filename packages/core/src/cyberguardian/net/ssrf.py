"""SSRF protection for outbound requests.

Every URL that CyberGuardian fetches (website scanner, Ollama/cloud providers
excepted — those are operator-configured endpoints) passes through
:class:`TargetGuard`. The guard:

1. Accepts only ``http``/``https`` URLs on an allow-list of ports (80/443 by default).
2. Rejects credentials in URLs, non-normalised IP literals (decimal/octal/hex),
   metadata hostnames and anything that resolves to a non-public address:
   loopback, private, link-local, unique-local, shared (CGNAT), multicast,
   reserved, unspecified, IPv4-mapped IPv6 and 6to4/Teredo embedded IPv4.
3. Resolves the hostname itself and hands the *validated addresses* to the HTTP
   client, which connects to one of them directly. The client never performs
   its own DNS lookup, which closes the DNS-rebinding window.
4. Is applied again to every redirect target.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-metadata",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)


class Resolver(Protocol):
    """Minimal interface so tests can inject deterministic answers."""

    async def resolve(self, host: str) -> list[str]: ...


class BlockedTargetError(ValueError):
    """Raised when a URL or address is not allowed."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class GuardPolicy:
    allowed_ports: frozenset[int] = frozenset({80, 443})
    max_redirects: int = 5
    connect_timeout: float = 5.0
    total_timeout: float = 25.0
    max_header_bytes: int = 64 * 1024
    max_body_bytes: int = 512 * 1024
    dns_timeout: float = 4.0
    min_request_interval: float = 0.5
    #: Only ever set to False by tests that run a local HTTP server.
    block_non_public: bool = True


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    addresses: tuple[str, ...]
    hostname_literal_ip: bool = False

    @property
    def is_tls(self) -> bool:
        return self.scheme == "https"

    def request_target(self) -> str:
        return self.path or "/"


@lru_cache(maxsize=4096)
def blocked_reason(ip_text: str) -> str | None:
    """Return why *ip_text* must not be connected to, or None if it is a normal public address."""
    try:
        ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    except ValueError:
        return "not an IP address"

    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        # Tunnelled IPv4 addresses must be classified like the IPv4 addresses they wrap.
        for embedded in (ip.ipv4_mapped, ip.sixtofour):
            if embedded is not None:
                candidates.append(embedded)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)  # (server, client)

    for cand in candidates:
        if cand.is_unspecified:
            return "unspecified address"
        if cand.is_loopback:
            return "loopback address"
        if cand.is_link_local:
            return "link-local address"
        if cand.is_multicast:
            return "multicast address"
        if cand.is_reserved:
            return "reserved address"
        if cand.is_private:
            return "private address"
        if not cand.is_global:
            return "non-public address"
    # Cloud metadata services that use otherwise "global-looking" ranges.
    if ip in ipaddress.ip_network("169.254.169.254/32") or ip in ipaddress.ip_network("100.100.100.200/32"):
        return "cloud metadata endpoint"
    if isinstance(ip, ipaddress.IPv6Address) and ip in ipaddress.ip_network("fd00:ec2::254/128"):
        return "cloud metadata endpoint"
    return None


def normalise_hostname(host: str) -> str:
    """Lower-case, IDNA-encode and strip the trailing dot of *host*."""
    host = host.strip().strip("[]")
    if host.endswith("."):
        host = host.rstrip(".")
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        msg = "hostname is not a valid IDNA name"
        raise BlockedTargetError("invalid_hostname", msg) from exc


def parse_ip_literal(host: str) -> str | None:
    """Return the canonical IP text if *host* is an IP literal in any common notation, else None.

    ``ipaddress`` rejects shorthand forms such as ``2130706433``, ``0x7f.0.0.1`` or ``0177.0.0.1``
    that operating systems happily accept, so those are resolved with ``inet_aton`` first.
    """
    candidate = host
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if all(c in "0123456789abcdefxX." for c in candidate) and any(c.isdigit() for c in candidate):
        try:
            packed = socket.inet_aton(candidate)
            return str(ipaddress.ip_address(packed))
        except OSError:
            return None
    return None


class SystemResolver:
    """Default resolver built on dnspython's async resolver."""

    def __init__(self, timeout: float = 4.0, nameservers: list[str] | None = None) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    async def resolve(self, host: str) -> list[str]:
        addresses: list[str] = []
        nxdomain = False
        transport_errors: list[Exception] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = await self._resolver.resolve(host, rdtype)
                addresses.extend(str(rr.address) for rr in answer)
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except dns.resolver.NoAnswer:
                # No records of this type is fine; the other family may have answers.
                continue
            except (
                dns.exception.Timeout,
                dns.resolver.NoNameservers,
                dns.resolver.LifetimeTimeout,
            ) as exc:
                transport_errors.append(exc)
        if not addresses:
            if nxdomain and not transport_errors:
                msg = "hostname does not exist (NXDOMAIN)"
                raise BlockedTargetError("dns_nxdomain", msg) from (transport_errors[0] if transport_errors else None)
            if transport_errors:
                msg = f"DNS resolution failed: {transport_errors[0].__class__.__name__}"
                raise BlockedTargetError("dns_failed", msg) from transport_errors[0]
            msg = "hostname has no A or AAAA records"
            raise BlockedTargetError("dns_no_answer", msg)
        return addresses


class TargetGuard:
    """Validates URLs before any connection is made."""

    def __init__(self, policy: GuardPolicy | None = None, resolver: Resolver | None = None) -> None:
        self.policy = policy or GuardPolicy()
        self._resolver = resolver

    def _get_resolver(self) -> Resolver:
        if self._resolver is None:
            self._resolver = SystemResolver(timeout=self.policy.dns_timeout)
        return self._resolver

    async def resolve_host(self, host: str) -> tuple[str, ...]:
        host = normalise_hostname(host)
        literal = parse_ip_literal(host)
        if literal is not None:
            if self.policy.block_non_public:
                reason = blocked_reason(literal)
                if reason:
                    msg = f"{host} is a {reason}"
                    raise BlockedTargetError("blocked_address", msg)
            return (literal,)
        if self.policy.block_non_public:
            if host in METADATA_HOSTNAMES:
                msg = f"{host} is a cloud metadata hostname"
                raise BlockedTargetError("blocked_hostname", msg)
            if host == "localhost" or any(host.endswith(s) for s in BLOCKED_HOSTNAME_SUFFIXES):
                msg = f"{host} is a local hostname"
                raise BlockedTargetError("blocked_hostname", msg)
        try:
            addresses = await asyncio.wait_for(self._get_resolver().resolve(host), timeout=self.policy.dns_timeout + 1)
        except TimeoutError as exc:
            msg = "DNS resolution timed out"
            raise BlockedTargetError("dns_timeout", msg) from exc
        if not addresses:
            msg = "hostname has no A or AAAA records"
            raise BlockedTargetError("dns_no_answer", msg)
        canonical: list[str] = []
        for addr in addresses:
            try:
                canonical.append(str(ipaddress.ip_address(addr.split("%", 1)[0])))
            except ValueError as exc:
                msg = f"resolver returned an invalid address: {addr!r}"
                raise BlockedTargetError("dns_invalid_answer", msg) from exc
        if self.policy.block_non_public:
            # Every address must be public. A hostname with a mix of public and private
            # answers is rejected outright so the client cannot be tricked into the private one.
            for addr in canonical:
                reason = blocked_reason(addr)
                if reason:
                    msg = f"{host} resolves to {addr}, a {reason}"
                    raise BlockedTargetError("blocked_address", msg)
        return tuple(dict.fromkeys(canonical))

    async def validate_url(self, url: str) -> ValidatedTarget:
        url = url.strip()
        if len(url) > 2048:
            msg = "URL is too long"
            raise BlockedTargetError("url_too_long", msg)
        if any(ord(ch) < 0x20 or ch == " " for ch in url):
            msg = "URL contains control characters or spaces"
            raise BlockedTargetError("invalid_url", msg)
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            msg = "URL could not be parsed"
            raise BlockedTargetError("invalid_url", msg) from exc
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            msg = f"scheme {parts.scheme!r} is not allowed (http/https only)"
            raise BlockedTargetError("blocked_scheme", msg)
        if not parts.hostname:
            msg = "URL has no hostname"
            raise BlockedTargetError("invalid_url", msg)
        if parts.username is not None or parts.password is not None:
            msg = "credentials in URLs are not allowed"
            raise BlockedTargetError("invalid_url", msg)
        host = normalise_hostname(parts.hostname)
        if not host:
            msg = "URL has an empty hostname"
            raise BlockedTargetError("invalid_url", msg)
        port = parts.port or (443 if scheme == "https" else 80)
        if port not in self.policy.allowed_ports:
            msg = f"port {port} is not allowed (allowed: {sorted(self.policy.allowed_ports)})"
            raise BlockedTargetError("blocked_port", msg)
        addresses = await self.resolve_host(host)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        # Rebuild the URL without fragments; the host is already normalised.
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        clean = f"{scheme}://{netloc}{path}"
        return ValidatedTarget(
            url=clean,
            scheme=scheme,
            host=host,
            port=port,
            path=path,
            addresses=addresses,
            hostname_literal_ip=parse_ip_literal(host) is not None,
        )


__all__ = [
    "BLOCKED_HOSTNAME_SUFFIXES",
    "METADATA_HOSTNAMES",
    "BlockedTargetError",
    "GuardPolicy",
    "Resolver",
    "SystemResolver",
    "TargetGuard",
    "ValidatedTarget",
    "blocked_reason",
    "normalise_hostname",
    "parse_ip_literal",
]
