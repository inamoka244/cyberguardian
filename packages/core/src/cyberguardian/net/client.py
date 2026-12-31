"""A deliberately small HTTP/1.1 client with SSRF-safe, pinned connections.

``SafeHttpClient`` never resolves hostnames itself. It receives a
:class:`~cyberguardian.net.ssrf.ValidatedTarget` whose addresses were already
checked by :class:`~cyberguardian.net.ssrf.TargetGuard`, connects to one of
those addresses directly, and sets the ``Host`` header and TLS ``server_hostname``
from the original hostname. This makes DNS rebinding ineffective: the address
that was validated is the address that is connected to.

It intentionally supports only what the scanners need (GET/HEAD, un-compressed
responses, bounded header/body sizes, strict timeouts) so the attack surface
stays small.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from cyberguardian.net.ssrf import BlockedTargetError, GuardPolicy, TargetGuard, ValidatedTarget

USER_AGENT = "CyberGuardian/0.1 (+https://github.com/inamoka244/cyberguardian)"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_PORTS = {"http": 80, "https": 443}


class FetchError(Exception):
    """A network-level failure (not a policy block)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class TlsVerificationError(FetchError):
    """The server certificate could not be verified; ``tls`` holds the evidence."""

    def __init__(self, info: TlsInfo, message: str) -> None:
        super().__init__("tls_verification_failed", message)
        self.tls = info


@dataclass
class TlsInfo:
    version: str | None = None
    cipher: str | None = None
    cert_pem: str | None = None
    verification_error: str | None = None
    verification_error_code: int | None = None


@dataclass
class SafeResponse:
    status: int
    reason: str
    header_list: list[tuple[str, str]]
    body: bytes
    url: str = ""
    redirects: list[str] = field(default_factory=list)
    tls: TlsInfo | None = None
    truncated: bool = False
    elapsed_ms: int = 0

    def header(self, name: str) -> str | None:
        name = name.lower()
        for key, value in self.header_list:
            if key == name:
                return value
        return None

    def headers_multi(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.header_list if key == name]

    def headers(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, value in self.header_list:
            out[key] = value if key not in out else f"{out[key]}, {value}"
        return out

    def text(self, max_chars: int = 200_000) -> str:
        return self.body[:max_chars].decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()


# --------------------------------------------------------------------------- pure helpers


def parse_http_headers(raw: bytes) -> tuple[int, str, list[tuple[str, str]]]:
    """Parse an HTTP/1.x status line plus header block (the bytes before the blank line)."""
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        msg = f"malformed status line: {status_line[:120]!r}"
        raise FetchError("bad_response", msg)
    status = int(parts[1])
    reason = parts[2] if len(parts) == 3 else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in (" ", "\t") and headers:  # obsolete line folding (RFC 7230 §3.3.4)
            key, prev = headers[-1]
            headers[-1] = (key, f"{prev} {line.strip()}")
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        # RFC 9112 §5.1: whitespace between field name and colon is invalid; such
        # lines are dropped because some intermediaries interpret them differently.
        if not key or key != key.strip() or " " in key or "\t" in key:
            continue
        headers.append((key.lower(), value.strip()))
    return status, reason, headers


def decode_chunked(data: bytes, limit: int) -> tuple[bytes, bool]:
    """Best-effort decoding of a chunked body. Returns ``(body, truncated)``."""
    out = bytearray()
    pos = 0
    truncated = False
    while pos < len(data):
        nl = data.find(b"\r\n", pos)
        if nl == -1:
            truncated = True
            break
        size_token = data[pos:nl].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError:
            truncated = True
            break
        pos = nl + 2
        if size == 0:
            break
        out.extend(data[pos : pos + size])
        pos += size + 2
        if len(out) >= limit:
            truncated = True
            break
    return bytes(out[:limit]), truncated


def certificate_summary(cert_pem: str, *, now: datetime | None = None) -> dict[str, Any]:
    """Extract non-secret facts from a PEM certificate, used as scan evidence."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_type = "rsa"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type = f"ec-{pub.curve.name}"
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key_type = "eddsa"
    else:
        key_type = type(pub).__name__
    key_size = getattr(pub, "key_size", None)
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    except Exception:
        sig_hash = "unknown"
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = list(sans.get_values_for_type(x509.DNSName))
        ips = [str(i) for i in sans.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names, ips = [], []
    cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = now or datetime.now(UTC)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cn[0].value if cn else cert.issuer.rfc4514_string(),
        "subject_alt_names": names,
        "subject_alt_ips": ips,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days,
        "lifetime_days": (not_after - not_before).days,
        "key_type": key_type,
        "key_size": key_size,
        "signature_hash": sig_hash,
        "serial": format(cert.serial_number, "x"),
    }


def _host_header(target: ValidatedTarget) -> str:
    host = f"[{target.host}]" if ":" in target.host else target.host
    if target.port != DEFAULT_PORTS.get(target.scheme):
        host = f"{host}:{target.port}"
    return host


def _safe_header(name: str, value: str) -> bool:
    combined = name + value
    return "\r" not in combined and "\n" not in combined and ":" not in name and name.strip() != ""


# --------------------------------------------------------------------------- client


class SafeHttpClient:
    """Async HTTP client that only talks to addresses validated by a :class:`TargetGuard`."""

    def __init__(
        self,
        guard: TargetGuard | None = None,
        policy: GuardPolicy | None = None,
        *,
        user_agent: str = USER_AGENT,
    ) -> None:
        self.policy = policy or GuardPolicy()
        self.guard = guard or TargetGuard(self.policy)
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._last_request: dict[str, float] = {}
        self._ssl_verified = ssl.create_default_context()
        self._ssl_unverified = ssl.create_default_context()
        self._ssl_unverified.check_hostname = False
        self._ssl_unverified.verify_mode = ssl.CERT_NONE
        self.user_agent = user_agent

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        max_body_bytes: int | None = None,
        accept: str = "*/*",
        total_timeout: float | None = None,
    ) -> SafeResponse:
        """Fetch *url*, validating every hop through the SSRF guard."""
        method = method.upper()
        if method not in ("GET", "HEAD"):
            msg = "SafeHttpClient only supports GET and HEAD"
            raise ValueError(msg)
        max_body = min(max_body_bytes or self.policy.max_body_bytes, self.policy.max_body_bytes)
        current = url
        chain: list[str] = []
        started = time.monotonic()
        deadline = started + (total_timeout or self.policy.total_timeout)

        for _hop in range(self.policy.max_redirects + 1):
            target = await self.guard.validate_url(current)  # SSRF check on EVERY hop
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("timeout", "total time budget exhausted before request")
            await self._throttle(target.host)
            response = await self._single_request(
                target,
                method,
                headers=headers,
                max_body=max_body,
                accept=accept,
                timeout=min(remaining, self.policy.total_timeout),
            )
            chain.append(current)
            location = response.header("location")
            if follow_redirects and response.status in REDIRECT_STATUSES and location:
                nxt = urljoin(current, location)
                if nxt == current:
                    raise FetchError("too_many_redirects", f"redirect loop at {current}")
                current = nxt
                continue
            response.url = current
            response.redirects = chain
            response.elapsed_ms = int((time.monotonic() - started) * 1000)
            return response
        raise FetchError("too_many_redirects", f"more than {self.policy.max_redirects} redirects")

    async def probe_tls(
        self,
        target: ValidatedTarget,
        *,
        minimum_version: ssl.TLSVersion,
        maximum_version: ssl.TLSVersion,
    ) -> str | None:
        """Handshake with a constrained TLS version range and return the negotiated version name.

        Used to find out whether a server still accepts deprecated protocol versions. Returns
        None when no handshake in the range succeeds. Only validated targets are accepted.
        """
        ctx = ssl.create_default_context()
        ctx.minimum_version = minimum_version
        ctx.maximum_version = maximum_version
        if maximum_version < ssl.TLSVersion.TLSv1_2:
            # OpenSSL 3 refuses TLS < 1.2 at the default security level; the probe must
            # be allowed to offer them so that acceptance can be detected.
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        for ip in target.addresses:
            writer: asyncio.StreamWriter | None = None
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, target.port, ssl=ctx, server_hostname=target.host),
                    timeout=self.policy.connect_timeout,
                )
                ssl_object = writer.get_extra_info("ssl_object")
                return ssl_object.version() if ssl_object is not None else None
            except (TimeoutError, OSError, ssl.SSLError, ValueError):
                continue
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except (OSError, ssl.SSLError):  # pragma: no cover
                        pass
        return None

    def close(self) -> None:  # nothing persistent to close; kept for API symmetry
        return None

    # ----------------------------------------------------------------- internals

    async def _throttle(self, host: str) -> None:
        lock = self._host_locks.setdefault(host, asyncio.Lock())
        async with lock:
            wait = self.policy.min_request_interval - (time.monotonic() - self._last_request.get(host, 0.0))
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request[host] = time.monotonic()

    async def _single_request(
        self,
        target: ValidatedTarget,
        method: str,
        *,
        headers: dict[str, str] | None,
        max_body: int,
        accept: str,
        timeout: float,
    ) -> SafeResponse:
        last_error: Exception | None = None
        for ip in target.addresses:
            try:
                return await asyncio.wait_for(
                    self._exchange(ip, target, method, headers=headers, max_body=max_body, accept=accept),
                    timeout=timeout,
                )
            except TlsVerificationError:
                raise  # host-level problem: no point trying the other addresses
            except TimeoutError:
                last_error = FetchError("timeout", f"request to {target.host} ({ip}) timed out after {timeout:.1f}s")
            except BlockedTargetError:
                raise
            except (
                OSError,
                ssl.SSLError,
                FetchError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
            ) as exc:
                last_error = exc
        if isinstance(last_error, FetchError):
            raise last_error from None
        detail = f"{last_error.__class__.__name__}: {last_error}" if last_error else "no address succeeded"
        code = "tls_error" if isinstance(last_error, ssl.SSLError) else "connection_failed"
        raise FetchError(code, f"could not reach {target.host}: {detail}") from last_error

    async def _exchange(
        self,
        ip: str,
        target: ValidatedTarget,
        method: str,
        *,
        headers: dict[str, str] | None,
        max_body: int,
        accept: str,
    ) -> SafeResponse:
        reader, writer = await asyncio.wait_for(self._open(ip, target), timeout=self.policy.connect_timeout)
        try:
            tls_info = TlsInfo()
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is not None:
                tls_info.version = ssl_object.version()
                cipher = ssl_object.cipher()
                tls_info.cipher = cipher[0] if cipher else None
                der = ssl_object.getpeercert(binary_form=True)
                if der:
                    tls_info.cert_pem = ssl.DER_cert_to_PEM_cert(der)
            extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items() if _safe_header(k, v))
            request = (
                f"{method} {target.request_target()} HTTP/1.1\r\n"
                f"Host: {_host_header(target)}\r\n"
                f"User-Agent: {self.user_agent}\r\n"
                f"Accept: {accept}\r\n"
                "Accept-Encoding: identity\r\n"
                "Connection: close\r\n"
                f"{extra}"
                "\r\n"
            )
            writer.write(request.encode("latin-1"))
            await writer.drain()

            raw_header_block = await reader.readuntil(b"\r\n\r\n")
            status, reason, header_list = parse_http_headers(raw_header_block)
            body = b""
            truncated = False
            if method != "HEAD" and status not in (204, 304):
                te = next((v for k, v in header_list if k == "transfer-encoding"), "").lower()
                cl = next((v for k, v in header_list if k == "content-length"), None)
                if "chunked" in te:
                    raw = await reader.read(max_body * 2 + 1024)
                    body, truncated = decode_chunked(raw, max_body)
                elif cl is not None and cl.strip().isdigit():
                    length = int(cl)
                    body = await reader.read(min(length, max_body))
                    truncated = length > max_body
                else:
                    body = await reader.read(max_body)
                    truncated = len(body) >= max_body
            return SafeResponse(
                status=status,
                reason=reason,
                header_list=header_list,
                body=body,
                tls=tls_info,
                truncated=truncated,
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):  # pragma: no cover - servers may reset after errors
                pass

    async def _open(self, ip: str, target: ValidatedTarget) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a connection pinned to *ip*.

        If certificate verification fails, a *second* handshake is made with verification
        disabled purely to read the presented certificate as evidence. No HTTP request is
        ever sent over that unverified connection.
        """
        limit = self.policy.max_header_bytes + 16
        try:
            return await asyncio.open_connection(
                ip,
                target.port,
                ssl=self._ssl_verified if target.is_tls else None,
                server_hostname=target.host if target.is_tls else None,
                limit=limit,
            )
        except ssl.SSLCertVerificationError as exc:
            info = await self._collect_unverified_cert(ip, target)
            info.verification_error = exc.verify_message
            info.verification_error_code = exc.verify_code
            raise TlsVerificationError(info, exc.verify_message) from exc

    async def _collect_unverified_cert(self, ip: str, target: ValidatedTarget) -> TlsInfo:
        info = TlsInfo()
        try:
            _reader, writer = await asyncio.open_connection(
                ip,
                target.port,
                ssl=self._ssl_unverified,
                server_hostname=target.host,
                limit=1024,
            )
        except (OSError, ssl.SSLError):
            return info
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is not None:
                info.version = ssl_object.version()
                der = ssl_object.getpeercert(binary_form=True)
                if der:
                    info.cert_pem = ssl.DER_cert_to_PEM_cert(der)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):  # pragma: no cover
                pass
        return info


__all__ = [
    "REDIRECT_STATUSES",
    "USER_AGENT",
    "FetchError",
    "SafeHttpClient",
    "SafeResponse",
    "TlsInfo",
    "TlsVerificationError",
    "certificate_summary",
    "decode_chunked",
    "parse_http_headers",
]
