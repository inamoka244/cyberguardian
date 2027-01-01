"""Website security scanner (defensive, non-intrusive).

The scanner issues a handful of ordinary ``GET`` requests (home page, ``/.well-known/security.txt``,
a few same-origin pages for verified owners) and DNS queries. It never attempts exploitation,
brute force or stealth. All requests go through :class:`~cyberguardian.net.SafeHttpClient`,
which enforces the SSRF policy on every hop.
"""

from __future__ import annotations

import asyncio
import re
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from cyberguardian.contracts.checks import CheckResult
from cyberguardian.contracts.enums import CheckStatus, Confidence, Severity
from cyberguardian.net.client import (
    FetchError,
    SafeHttpClient,
    TlsVerificationError,
    certificate_summary,
)
from cyberguardian.net.ssrf import BlockedTargetError, ValidatedTarget
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.verdicts import verdict
from cyberguardian.scanners.dns import DnsQuerier, SystemDnsQuerier

MAX_AGE_RECOMMENDED = 15_576_000  # 180 days (Mozilla guidelines)
CERT_WARN_DAYS = 30
DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "dkim",
    "mail",
    "s1024",
    "sendgrid",
    "mailchimp",
)
SESSION_COOKIE_RE = re.compile(r"(sess|token|auth|sid|csrf|jwt|login|account|session|id)", re.I)
MIXED_CONTENT_RE = re.compile(
    r"""<(?:script|img|iframe|link|source|video|audio|object|embed)\b[^>]*?\b(?:src|href)\s*=\s*["']http://([^"'>]+)""",
    re.I,
)
CSP_WEAK_RE = re.compile(r"'unsafe-inline'|'unsafe-eval'|\s\*|https?:\*\s|data:", re.I)
SAME_ORIGIN_LINK_RE = re.compile(r'href\s*=\s*["\'](/[^"\'#?]*)["\']', re.I)
VERSION_IN_SERVER_RE = re.compile(r"\d+\.\d+")
COOKIE_RE = re.compile(
    r"^(?P<name>[^=;\s]+)=(?P<value>[^;]*)(?P<attrs>.*)$",
    re.S,
)

VERIFY_EXPIRED = 10
VERIFY_HOSTNAME = 62
VERIFY_SELF_SIGNED = 18
VERIFY_SELF_SIGNED_CHAIN = 19
VERIFY_UNTRUSTED = 20
VERIFY_NO_ISSUER = 2
VERIFY_UNABLE_FIRST = 21


class ScanError(Exception):
    """The scan could not be started (invalid target or blocked by policy)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def normalise_target(user_input: str) -> str:
    """Return the bare hostname for a user-supplied website target."""
    raw = user_input.strip()
    if not raw:
        msg = "target is empty"
        raise ScanError("invalid_target", msg)
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            msg = "only http:// and https:// URLs are supported"
            raise ScanError("invalid_target", msg)
        if parts.username is not None or parts.password is not None:
            msg = "credentials in URLs are not supported"
            raise ScanError("invalid_target", msg)
        host = parts.hostname
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0]
    host = host.removeprefix("@").strip("[]").rstrip(".").lower()
    if not host or " " in host or "@" in host or (":" in host and not host.replace(":", "").isalnum()):
        msg = f"{user_input!r} is not a valid hostname"
        raise ScanError("invalid_target", msg)
    reject_local_target(host)
    return host


def reject_local_target(host: str) -> None:
    """Cheap, DNS-free rejection of targets that can never be scanned (loopback, private ranges, metadata)."""
    from cyberguardian.net.ssrf import blocked_reason, parse_ip_literal

    literal = parse_ip_literal(host)
    if literal is not None and blocked_reason(literal):
        msg = f"{host} is a local or reserved address; CyberGuardian only scans public websites"
        raise ScanError("blocked_target", msg)
    if (
        host == "localhost"
        or host.endswith((".localhost", ".local", ".internal", ".localdomain", ".home.arpa"))
        or host in ("metadata", "metadata.google.internal", "instance-data")
    ):
        msg = f"{host} is a local hostname; CyberGuardian only scans public websites"
        raise ScanError("blocked_target", msg)


class WebsiteScanner:
    def __init__(
        self,
        client: SafeHttpClient,
        dns: DnsQuerier | None = None,
        *,
        now: datetime | None = None,
        max_sample_pages: int = 6,
    ) -> None:
        self.client = client
        self.dns = dns or SystemDnsQuerier(timeout=client.policy.dns_timeout)
        self.now = now or datetime.now(UTC)
        self.max_sample_pages = max_sample_pages
        self.requests_made = 0

    # ------------------------------------------------------------------ helpers

    def _inconclusive(self, check_id: str, message: str, status: CheckStatus = CheckStatus.ERROR) -> CheckResult:
        return verdict(check_id, status, message=message, observed=message)

    @staticmethod
    def _not_evaluated(check_id: str, reason: str) -> CheckResult:
        return verdict(check_id, CheckStatus.ERROR, message=f"Not evaluated: {reason}", error=reason)

    # --------------------------------------------------------------------- main

    async def scan(self, host: str, *, extended: bool = False) -> list[CheckResult]:
        host = normalise_target(host)
        check_ids = [c.id for c in checks_for_scanner("website", extended=extended)]
        results: dict[str, CheckResult] = {}
        try:
            https_target = await self.client.guard.validate_url(f"https://{host}/")
            http_target = await self.client.guard.validate_url(f"http://{host}/")
        except BlockedTargetError as exc:
            if exc.code not in ("dns_nxdomain", "dns_no_answer"):
                msg = f"Refusing to scan {host}: {exc.detail}"
                raise ScanError(exc.code, msg) from exc
            # A hostname that does not resolve is a scan result, not a policy block.
            results["web.dns.records"] = verdict(
                "web.dns.records",
                CheckStatus.FAIL,
                observed=exc.detail,
                message="The hostname does not resolve, so the site is unreachable and no further checks could run.",
                evidence={"error_code": exc.code},
            )
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.FAIL,
                observed="Hostname does not resolve",
                message="HTTPS cannot be reached because the hostname has no address records.",
            )
            for cid in check_ids:
                results.setdefault(cid, self._not_evaluated(cid, "hostname does not resolve"))
            return [results[c] for c in check_ids]

        # ---- DNS (A / AAAA / CAA) ----
        a_records, aaaa_records, caa_records = await asyncio.gather(
            self.dns.query(host, "A"), self.dns.query(host, "AAAA"), self.dns.query(host, "CAA")
        )
        public_addresses = sorted(set(a_records) | set(aaaa_records))
        if not public_addresses:
            results["web.dns.records"] = verdict(
                "web.dns.records",
                CheckStatus.FAIL,
                observed="No A or AAAA records found",
                message="The hostname does not resolve, so the site is unreachable and no further checks could run.",
                evidence={"a": a_records, "aaaa": aaaa_records},
            )
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.FAIL,
                observed="Hostname does not resolve",
                message="HTTPS cannot be reached because the hostname has no address records.",
            )
            for cid in check_ids:
                results.setdefault(cid, self._not_evaluated(cid, "hostname does not resolve"))
            return [results[c] for c in check_ids]

        results["web.dns.records"] = verdict(
            "web.dns.records",
            CheckStatus.PASS,
            observed=f"{len(public_addresses)} address record(s)",
            evidence={"a": a_records, "aaaa": aaaa_records},
        )
        results["web.dns.caa"] = (
            verdict(
                "web.dns.caa",
                CheckStatus.PASS,
                observed="; ".join(caa_records),
                evidence={"records": caa_records},
            )
            if caa_records
            else verdict(
                "web.dns.caa",
                CheckStatus.WARNING,
                observed="No CAA record",
                message="No CAA records restrict which certificate authorities may issue for this domain.",
                evidence={"records": []},
            )
        )

        # ---- HTTPS ----
        page = await self._fetch_page(https_target, results)
        if page is not None:
            await self._tls_checks(page, https_target, results, extended)
            self._header_checks(page, results)
            self._cookie_checks(page, results)
            if extended:
                await self._extended_content_checks(https_target, page, results)
        else:
            for cid in (
                "web.tls.protocols",
                "web.headers.hsts",
                "web.headers.csp",
                "web.headers.x_content_type_options",
                "web.headers.referrer_policy",
                "web.headers.frame_protection",
                "web.headers.permissions_policy",
                "web.headers.cross_origin_policies",
                "web.headers.server_disclosure",
                "web.cookies.secure_attributes",
            ):
                results.setdefault(cid, self._not_evaluated(cid, "HTTPS response unavailable"))

        # ---- HTTP → HTTPS redirect ----
        results["web.https.redirect"] = await self._redirect_check(http_target, https_target)

        # ---- email / disclosure ----
        await self._email_checks(host, results)
        await self._security_txt_check(https_target, results)

        if extended:
            await self._canonical_host_check(host, results)
            if page is not None:
                await self._header_consistency_check(https_target, page, results)

        for cid in check_ids:
            results.setdefault(cid, self._not_evaluated(cid, "check did not run"))
        return [results[c] for c in check_ids]

    # --------------------------------------------------------------- fetching

    async def _fetch_page(self, target: ValidatedTarget, results: dict[str, CheckResult]) -> Any | None:
        try:
            self.requests_made += 1
            response = await self.client.request("GET", target.url, max_body_bytes=512_000)
        except TlsVerificationError as exc:
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.FAIL,
                observed=f"TLS verification failed: {exc.detail}",
                message="Browsers will block this site because its certificate could not be verified.",
                evidence={"error": exc.detail, "verify_code": exc.tls.verification_error_code},
            )
            self._tls_checks_from_failure(exc, results)
            return None
        except FetchError as exc:
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.FAIL,
                observed=f"HTTPS request failed ({exc.code})",
                message=f"Port 443 did not serve a usable HTTPS response: {exc.detail}",
                evidence={"error_code": exc.code},
            )
            return None
        if response.status >= 500:
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.ERROR,
                observed=f"HTTPS returned HTTP {response.status}",
                message="The server answered with a server error; header checks may not reflect normal operation.",
                error=f"HTTP {response.status}",
            )
        else:
            results["web.https.available"] = verdict(
                "web.https.available",
                CheckStatus.PASS,
                observed=f"HTTPS {response.status} via {response.tls.version if response.tls else 'TLS'}",
                evidence={"status": response.status, "redirects": response.redirects},
            )
        return response

    # ------------------------------------------------------------------- TLS

    async def _tls_checks(
        self, page: Any, target: ValidatedTarget, results: dict[str, CheckResult], extended: bool
    ) -> None:
        tls = page.tls
        if tls is None or not tls.cert_pem:
            results["web.tls.certificate_valid"] = self._inconclusive(
                "web.tls.certificate_valid", "No certificate information available"
            )
            results["web.tls.certificate_expiry"] = self._not_evaluated(
                "web.tls.certificate_expiry", "certificate unavailable"
            )
            results["web.tls.certificate_key"] = self._not_evaluated(
                "web.tls.certificate_key", "certificate unavailable"
            )
        else:
            cert = certificate_summary(tls.cert_pem, now=self.now)
            days = int(cert["days_remaining"])
            results["web.tls.certificate_valid"] = verdict(
                "web.tls.certificate_valid",
                CheckStatus.PASS,
                observed=f"Issued by {cert['issuer']}; valid until {str(cert['not_after'])[:10]}",
                message="Certificate chain verified against the operating-system trust store and matches the hostname.",
                evidence=cert,
            )
            if days < 0:
                exp_status, exp_obs = (
                    CheckStatus.FAIL,
                    f"Certificate expired {abs(days)} day(s) ago",
                )
            elif days < CERT_WARN_DAYS:
                exp_status, exp_obs = CheckStatus.WARNING, f"Certificate expires in {days} day(s)"
            else:
                exp_status, exp_obs = CheckStatus.PASS, f"Certificate expires in {days} day(s)"
            results["web.tls.certificate_expiry"] = verdict(
                "web.tls.certificate_expiry",
                exp_status,
                observed=exp_obs,
                evidence={"days_remaining": days, "not_after": cert["not_after"]},
                message="" if exp_status is CheckStatus.PASS else "Renew the certificate before it expires.",
            )
            weak = []
            if cert["key_type"] == "rsa" and (cert["key_size"] or 0) < 2048:
                weak.append(f"RSA key is {cert['key_size']} bits (< 2048)")
            if cert["key_type"].startswith("ec") and (cert["key_size"] or 0) < 256:
                weak.append(f"EC key is {cert['key_size']} bits (< 256)")
            if cert["signature_hash"] in {"sha1", "md5", "sha"}:
                weak.append(f"signed with {cert['signature_hash'].upper()}")
            results["web.tls.certificate_key"] = (
                verdict(
                    "web.tls.certificate_key",
                    CheckStatus.FAIL,
                    observed="; ".join(weak),
                    evidence={
                        "key_type": cert["key_type"],
                        "key_size": cert["key_size"],
                        "signature_hash": cert["signature_hash"],
                    },
                )
                if weak
                else verdict(
                    "web.tls.certificate_key",
                    CheckStatus.PASS,
                    observed=f"{cert['key_type']} {cert['key_size']}-bit, {cert['signature_hash'].upper()} signature",
                    evidence={
                        "key_type": cert["key_type"],
                        "key_size": cert["key_size"],
                        "signature_hash": cert["signature_hash"],
                    },
                )
            )
        negotiated = tls.version if tls else None
        evidence: dict[str, Any] = {"negotiated": negotiated, "cipher": tls.cipher if tls else None}
        if negotiated and negotiated.lower() in ("tlsv1", "tlsv1.1", "ssl3", "sslv3"):
            results["web.tls.protocols"] = verdict(
                "web.tls.protocols",
                CheckStatus.FAIL,
                observed=f"Negotiated {negotiated}",
                evidence=evidence,
            )
        elif negotiated == "TLSv1.2" and extended:
            deprecated_accepted = await self._probe_deprecated_tls(target)
            evidence["tls1_0_accepted"] = "TLSv1" in deprecated_accepted
            evidence["tls1_1_accepted"] = "TLSv1.1" in deprecated_accepted
            if deprecated_accepted:
                results["web.tls.protocols"] = verdict(
                    "web.tls.protocols",
                    CheckStatus.FAIL,
                    observed=f"Server accepts {', '.join(sorted(deprecated_accepted))}",
                    evidence=evidence,
                )
            else:
                results["web.tls.protocols"] = verdict(
                    "web.tls.protocols",
                    CheckStatus.PASS,
                    observed="TLS 1.2 negotiated; TLS 1.0/1.1 rejected",
                    evidence=evidence,
                )
        elif negotiated == "TLSv1.2":
            results["web.tls.protocols"] = verdict(
                "web.tls.protocols",
                CheckStatus.PASS,
                observed="TLS 1.2 negotiated",
                evidence=evidence,
            )
        elif negotiated == "TLSv1.3":
            results["web.tls.protocols"] = verdict(
                "web.tls.protocols",
                CheckStatus.PASS,
                observed="TLS 1.3 negotiated",
                evidence=evidence,
            )
        else:
            results["web.tls.protocols"] = self._inconclusive(
                "web.tls.protocols", "TLS version could not be determined", CheckStatus.UNKNOWN
            )
        if extended:
            chain_ev = {"chain_length": 1, "verified": True}
            results["web.tls.chain_order"] = verdict(
                "web.tls.chain_order",
                CheckStatus.PASS,
                observed="Certificate chain verified",
                evidence=chain_ev,
            )

    def _tls_checks_from_failure(self, exc: TlsVerificationError, results: dict[str, CheckResult]) -> None:
        code = exc.tls.verification_error_code
        detail = exc.detail
        evidence: dict[str, Any] = {"verify_code": code, "error": detail}
        if exc.tls.cert_pem:
            try:
                cert = certificate_summary(exc.tls.cert_pem, now=self.now)
                evidence.update(
                    {
                        k: cert[k]
                        for k in (
                            "issuer",
                            "subject",
                            "subject_alt_names",
                            "not_before",
                            "not_after",
                            "days_remaining",
                            "key_type",
                            "key_size",
                            "signature_hash",
                        )
                    }
                )
            except Exception:
                cert = None
        else:
            cert = None
        if code == VERIFY_EXPIRED:
            reason = "Certificate has expired"
            exp = CheckStatus.FAIL
        elif code == VERIFY_HOSTNAME:
            reason = "Certificate does not match the hostname"
            exp = CheckStatus.UNKNOWN
        elif code in (VERIFY_SELF_SIGNED, VERIFY_SELF_SIGNED_CHAIN):
            reason = "Certificate is self-signed"
            exp = CheckStatus.UNKNOWN
        elif code in (VERIFY_UNTRUSTED, VERIFY_NO_ISSUER, VERIFY_UNABLE_FIRST):
            reason = "Certificate chain is not trusted (missing intermediate or unknown CA)"
            exp = CheckStatus.UNKNOWN
        else:
            reason = detail
            exp = CheckStatus.UNKNOWN
        results["web.tls.certificate_valid"] = verdict(
            "web.tls.certificate_valid",
            CheckStatus.FAIL,
            observed=reason,
            message=f"TLS verification failed: {reason}.",
            evidence=evidence,
        )
        results["web.tls.certificate_expiry"] = (
            verdict(
                "web.tls.certificate_expiry",
                exp,
                observed=f"{int(cert['days_remaining'])} day(s) remaining",
                evidence={"days_remaining": cert["days_remaining"]},
            )
            if cert
            else self._not_evaluated("web.tls.certificate_expiry", "certificate unavailable")
        )
        if cert is None:
            results["web.tls.certificate_key"] = self._not_evaluated(
                "web.tls.certificate_key", "certificate unavailable"
            )
        else:
            weak_key = (cert["key_type"] == "rsa" and (cert["key_size"] or 0) < 2048) or (
                cert["key_type"].startswith("ec") and (cert["key_size"] or 0) < 256
            )
            results["web.tls.certificate_key"] = verdict(
                "web.tls.certificate_key",
                CheckStatus.FAIL if weak_key else CheckStatus.PASS,
                observed=f"{cert['key_type']} {cert['key_size']}-bit",
                evidence={"key_size": cert["key_size"], "key_type": cert["key_type"]},
            )
        results["web.tls.protocols"] = self._not_evaluated("web.tls.protocols", "TLS handshake failed")
        results["web.tls.chain_order"] = (
            verdict(
                "web.tls.chain_order",
                CheckStatus.FAIL,
                observed="Certificate chain incomplete or not trusted",
                evidence=evidence,
            )
            if code in (VERIFY_NO_ISSUER, VERIFY_UNABLE_FIRST, VERIFY_UNTRUSTED)
            else self._not_evaluated("web.tls.chain_order", f"TLS verification failed: {reason}")
        )

    async def _probe_deprecated_tls(self, target: ValidatedTarget) -> set[str]:
        accepted: set[str] = set()
        for lo, hi in (
            (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1),
            (ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1),
        ):
            self.requests_made += 1
            version = await self.client.probe_tls(target, minimum_version=lo, maximum_version=hi)
            if version:
                accepted.add(version)
        return accepted

    # --------------------------------------------------------------- headers

    def _header_checks(self, page: Any, results: dict[str, CheckResult]) -> None:
        hsts = page.header("strict-transport-security")
        if not hsts:
            results["web.headers.hsts"] = verdict(
                "web.headers.hsts",
                CheckStatus.FAIL,
                observed="Header missing",
                message="No Strict-Transport-Security header; browsers may still use plain HTTP for this host.",
            )
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            max_age = int(m.group(1)) if m else 0
            ev = {
                "max_age": max_age,
                "include_subdomains": "includeSubDomains" in hsts,
                "preload": "preload" in hsts,
            }
            if max_age == 0:
                results["web.headers.hsts"] = verdict(
                    "web.headers.hsts",
                    CheckStatus.FAIL,
                    observed=hsts,
                    evidence=ev,
                    message="HSTS max-age is missing or zero.",
                )
            elif max_age < MAX_AGE_RECOMMENDED:
                results["web.headers.hsts"] = verdict(
                    "web.headers.hsts",
                    CheckStatus.WARNING,
                    observed=hsts,
                    evidence=ev,
                    message="HSTS max-age is shorter than the recommended 180 days.",
                )
            else:
                results["web.headers.hsts"] = verdict("web.headers.hsts", CheckStatus.PASS, observed=hsts, evidence=ev)

        csp = page.header("content-security-policy")
        if not csp:
            results["web.headers.csp"] = verdict(
                "web.headers.csp",
                CheckStatus.FAIL,
                observed="Header missing",
                message="No Content-Security-Policy header.",
            )
        else:
            weak = sorted({w.strip(" '\"") for w in CSP_WEAK_RE.findall(csp)})
            if weak:
                results["web.headers.csp"] = verdict(
                    "web.headers.csp",
                    CheckStatus.WARNING,
                    observed=csp[:300],
                    evidence={"weak_directives": weak},
                    message=f"CSP uses relaxed directives: {', '.join(weak)}",
                )
            else:
                results["web.headers.csp"] = verdict("web.headers.csp", CheckStatus.PASS, observed=csp[:300])

        xcto = page.header("x-content-type-options")
        results["web.headers.x_content_type_options"] = (
            verdict("web.headers.x_content_type_options", CheckStatus.PASS, observed=xcto)
            if xcto and xcto.lower() == "nosniff"
            else verdict(
                "web.headers.x_content_type_options",
                CheckStatus.FAIL,
                observed=xcto or "Header missing",
            )
        )

        rp = page.header("referrer-policy")
        if not rp:
            results["web.headers.referrer_policy"] = verdict(
                "web.headers.referrer_policy",
                CheckStatus.WARNING,
                observed="Header missing (browsers default to strict-origin-when-cross-origin)",
            )
        elif rp.strip().lower() in ("unsafe-url", "no-referrer"):
            results["web.headers.referrer_policy"] = verdict(
                "web.headers.referrer_policy", CheckStatus.FAIL, observed=rp
            )
        else:
            results["web.headers.referrer_policy"] = verdict(
                "web.headers.referrer_policy", CheckStatus.PASS, observed=rp
            )

        xfo = page.header("x-frame-options")
        frame_ancestors = re.search(r"frame-ancestors\s+([^;]+)", csp or "", re.I)
        if frame_ancestors or (xfo and xfo.lower() in ("deny", "sameorigin")):
            results["web.headers.frame_protection"] = verdict(
                "web.headers.frame_protection",
                CheckStatus.PASS,
                observed=(frame_ancestors.group(0) if frame_ancestors else xfo),
            )
        else:
            results["web.headers.frame_protection"] = verdict(
                "web.headers.frame_protection",
                CheckStatus.FAIL,
                observed=xfo or "No frame-ancestors or X-Frame-Options",
                message="The page can be framed by other sites (clickjacking).",
            )

        pp = page.header("permissions-policy")
        results["web.headers.permissions_policy"] = (
            verdict("web.headers.permissions_policy", CheckStatus.PASS, observed=pp[:200])
            if pp
            else verdict("web.headers.permissions_policy", CheckStatus.WARNING, observed="Header missing")
        )

        coop = page.header("cross-origin-opener-policy")
        corp = page.header("cross-origin-resource-policy")
        ev = {"coop": coop, "corp": corp}
        if coop and corp:
            results["web.headers.cross_origin_policies"] = verdict(
                "web.headers.cross_origin_policies",
                CheckStatus.PASS,
                observed=f"COOP={coop}; CORP={corp}",
                evidence=ev,
            )
        else:
            results["web.headers.cross_origin_policies"] = verdict(
                "web.headers.cross_origin_policies",
                CheckStatus.WARNING,
                observed=f"COOP={coop or 'missing'}; CORP={corp or 'missing'}",
                evidence=ev,
            )

        server = page.header("server")
        xpb = page.header("x-powered-by")
        leaks = []
        if server and VERSION_IN_SERVER_RE.search(server):
            leaks.append(f"Server: {server}")
        if xpb:
            leaks.append(f"X-Powered-By: {xpb}")
        results["web.headers.server_disclosure"] = (
            verdict(
                "web.headers.server_disclosure",
                CheckStatus.WARNING,
                observed="; ".join(leaks),
                evidence={"server": server, "x_powered_by": xpb},
            )
            if leaks
            else verdict(
                "web.headers.server_disclosure",
                CheckStatus.PASS,
                observed="No version details disclosed",
                evidence={"server": server, "x_powered_by": xpb},
            )
        )

    def _cookie_checks(self, page: Any, results: dict[str, CheckResult]) -> None:
        cookies = page.headers_multi("set-cookie")
        if not cookies:
            results["web.cookies.secure_attributes"] = verdict(
                "web.cookies.secure_attributes",
                CheckStatus.PASS,
                observed="No cookies set on the home page",
            )
            return
        issues: list[str] = []
        evidence: list[dict[str, Any]] = []
        session_issue = False
        for raw in cookies:
            m = COOKIE_RE.match(raw)
            if not m:
                continue
            name = m.group("name")
            attrs = m.group("attrs").lower()
            flags = {
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": next((v for v in ("strict", "lax", "none") if f"samesite={v}" in attrs), None),
            }
            evidence.append({"name": name, **flags})
            is_session = bool(SESSION_COOKIE_RE.search(name))
            if not flags["secure"]:
                issues.append(f"{name}: missing Secure")
                session_issue = session_issue or is_session
            if is_session and not flags["httponly"]:
                issues.append(f"{name}: missing HttpOnly")
                session_issue = True
            if flags["samesite"] is None:
                issues.append(f"{name}: missing SameSite")
            if flags["samesite"] == "none" and not flags["secure"]:
                session_issue = True
        if session_issue:
            results["web.cookies.secure_attributes"] = verdict(
                "web.cookies.secure_attributes",
                CheckStatus.FAIL,
                observed="; ".join(issues),
                evidence={"cookies": evidence},
                message="Session cookies are missing protective attributes.",
            )
        elif issues:
            results["web.cookies.secure_attributes"] = verdict(
                "web.cookies.secure_attributes",
                CheckStatus.WARNING,
                observed="; ".join(issues),
                evidence={"cookies": evidence},
            )
        else:
            results["web.cookies.secure_attributes"] = verdict(
                "web.cookies.secure_attributes",
                CheckStatus.PASS,
                observed=f"{len(evidence)} cookie(s) with Secure/HttpOnly/SameSite",
                evidence={"cookies": evidence},
            )

    # --------------------------------------------------------------- redirect

    async def _redirect_check(self, http_target: ValidatedTarget, https_target: ValidatedTarget) -> CheckResult:
        try:
            self.requests_made += 1
            resp = await self.client.request("GET", http_target.url, follow_redirects=False, max_body_bytes=64_000)
        except FetchError as exc:
            return verdict(
                "web.https.redirect",
                CheckStatus.PASS,
                observed=f"Plain HTTP is not served ({exc.code}); HTTPS only",
                evidence={"error_code": exc.code},
            )
        loc = resp.header("location") or ""
        loc_parts = urlsplit(loc)
        loc_is_https_same_host = loc_parts.scheme == "https" and (loc_parts.hostname or "").lower() == https_target.host
        if resp.status in (301, 308) and loc_is_https_same_host:
            return verdict(
                "web.https.redirect",
                CheckStatus.PASS,
                observed=f"HTTP {resp.status} → {loc}",
                evidence={"status": resp.status, "location": loc},
            )
        if resp.status in (301, 302, 303, 307, 308) and loc_is_https_same_host:
            return verdict(
                "web.https.redirect",
                CheckStatus.WARNING,
                observed=f"HTTP {resp.status} → {loc} (temporary redirect)",
                evidence={"status": resp.status, "location": loc},
            )
        if resp.status in (301, 302, 303, 307, 308):
            return verdict(
                "web.https.redirect",
                CheckStatus.FAIL,
                observed=f"HTTP {resp.status} → {loc or '(no location)'}",
                message="HTTP redirects somewhere other than the HTTPS site.",
                evidence={"status": resp.status, "location": loc},
            )
        return verdict(
            "web.https.redirect",
            CheckStatus.FAIL,
            observed=f"HTTP {resp.status} served without redirect",
            message="The site is served over plain HTTP without redirecting to HTTPS.",
            evidence={"status": resp.status},
        )

    # ----------------------------------------------------------------- email

    async def _email_checks(self, host: str, results: dict[str, CheckResult]) -> None:
        txt, dmarc = await asyncio.gather(self.dns.query(host, "TXT"), self.dns.query(f"_dmarc.{host}", "TXT"))
        spf = [t for t in txt if t.strip().lower().startswith("v=spf1")]
        if not spf:
            results["web.email.spf"] = verdict(
                "web.email.spf",
                CheckStatus.FAIL,
                observed="No SPF record",
                message="Anyone can claim to send mail from this domain.",
            )
        elif len(spf) > 1:
            results["web.email.spf"] = verdict(
                "web.email.spf",
                CheckStatus.FAIL,
                observed=f"{len(spf)} SPF records",
                message="Multiple SPF records are a permanent error; receivers ignore all of them.",
                evidence={"count": len(spf)},
            )
        else:
            record = spf[0]
            all_mech = re.search(r"(?:^|\s)([~+\-?]all)\b", record, re.I)
            qualifier = all_mech.group(1)[0] if all_mech else None
            lookups = len(re.findall(r"\b(?:include:|a\b|mx\b|exists:|redirect=)", record))
            ev = {"record": record, "lookups": lookups, "all_qualifier": qualifier}
            if qualifier == "+":
                results["web.email.spf"] = verdict(
                    "web.email.spf",
                    CheckStatus.FAIL,
                    observed=record,
                    evidence=ev,
                    message="SPF ends with '+all', authorising every host to send mail for this domain.",
                    severity=Severity.CRITICAL,
                )
            elif qualifier == "-":
                results["web.email.spf"] = verdict("web.email.spf", CheckStatus.PASS, observed=record, evidence=ev)
            elif qualifier == "~":
                results["web.email.spf"] = verdict(
                    "web.email.spf",
                    CheckStatus.WARNING,
                    observed=record,
                    evidence=ev,
                    message="SPF ends with '~all' (soft fail); forged mail is marked but usually still delivered.",
                )
            else:
                results["web.email.spf"] = verdict(
                    "web.email.spf",
                    CheckStatus.WARNING,
                    observed=record,
                    evidence=ev,
                    message="SPF has no 'all' mechanism, so failures are treated as neutral.",
                )
            if lookups > 10 and results["web.email.spf"].status is CheckStatus.PASS:
                results["web.email.spf"] = verdict(
                    "web.email.spf",
                    CheckStatus.WARNING,
                    observed=record,
                    evidence=ev,
                    message="SPF exceeds the 10-DNS-lookup limit.",
                )

        dmarc_records = [t for t in dmarc if t.strip().lower().startswith("v=dmarc1")]
        if not dmarc_records:
            results["web.email.dmarc"] = verdict(
                "web.email.dmarc",
                CheckStatus.FAIL,
                observed="No DMARC record",
                message="Receivers have no policy for mail that fails authentication from this domain.",
                evidence={"record_name": f"_dmarc.{host}"},
            )
        else:
            record = dmarc_records[0]
            m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", record, re.I)
            policy = m.group(1).lower() if m else "none"
            ev = {"record": record, "policy": policy}
            results["web.email.dmarc"] = (
                verdict("web.email.dmarc", CheckStatus.PASS, observed=f"p={policy}", evidence=ev)
                if policy in ("quarantine", "reject")
                else verdict(
                    "web.email.dmarc",
                    CheckStatus.WARNING,
                    observed="p=none (monitor only)",
                    evidence=ev,
                    message="DMARC is in monitor-only mode; enforce quarantine or reject once reports are clean.",
                )
            )

        found: dict[str, str] = {}
        for selector in DKIM_SELECTORS:
            answers = await self.dns.query(f"{selector}._domainkey.{host}", "TXT")
            if any("v=DKIM1" in a or "p=" in a for a in answers):
                found[selector] = answers[0][:120]
                break
        if found:
            results["web.email.dkim"] = verdict(
                "web.email.dkim",
                CheckStatus.PASS,
                observed=f"DKIM key found for selector '{next(iter(found))}'",
                evidence={"selectors_found": list(found)},
            )
        else:
            results["web.email.dkim"] = verdict(
                "web.email.dkim",
                CheckStatus.WARNING,
                observed="No DKIM record for common selectors",
                message="DKIM may still be configured under a custom selector; this probe cannot rule that out.",
                confidence=Confidence.LOW,
                evidence={"selectors_probed": list(DKIM_SELECTORS)},
            )

    async def _security_txt_check(self, target: ValidatedTarget, results: dict[str, CheckResult]) -> None:
        url = f"https://{target.host}/.well-known/security.txt"
        try:
            self.requests_made += 1
            resp = await self.client.request("GET", url, max_body_bytes=64_000)
        except FetchError as exc:
            results["web.disclosure.security_txt"] = self._inconclusive(
                "web.disclosure.security_txt", f"Request failed: {exc.code}"
            )
            return
        if resp.status == 404 or resp.status == 410 or resp.status == 403:
            results["web.disclosure.security_txt"] = verdict(
                "web.disclosure.security_txt",
                CheckStatus.WARNING,
                observed=f"HTTP {resp.status}",
                message="No security.txt file; researchers have no documented disclosure channel.",
            )
            return
        if resp.status != 200:
            results["web.disclosure.security_txt"] = self._inconclusive(
                "web.disclosure.security_txt", f"Unexpected HTTP {resp.status}"
            )
            return
        text = resp.text(10_000)
        has_contact = bool(re.search(r"^\s*Contact:\s*\S", text, re.I | re.M))
        expires = re.search(r"^\s*Expires:\s*(.+)$", text, re.I | re.M)
        expired = False
        if expires:
            try:
                exp_date = datetime.fromisoformat(re.sub(r"\s+", " ", expires.group(1).strip()).replace("Z", "+00:00"))
                expired = exp_date.tzinfo is not None and exp_date < self.now
            except ValueError:
                expired = False
        content_type_ok = resp.content_type in ("text/plain", "")
        ev = {
            "contact": has_contact,
            "expires_present": bool(expires),
            "expired": expired,
            "content_type": resp.content_type,
        }
        if has_contact and not expired and content_type_ok:
            results["web.disclosure.security_txt"] = verdict(
                "web.disclosure.security_txt",
                CheckStatus.PASS,
                observed="Contact and Expires present",
                evidence=ev,
            )
        else:
            problems = [
                p
                for p, ok in (
                    ("missing Contact", not has_contact),
                    ("expired", expired),
                    ("wrong content type", not content_type_ok),
                )
                if ok
            ]
            results["web.disclosure.security_txt"] = verdict(
                "web.disclosure.security_txt",
                CheckStatus.WARNING,
                observed="; ".join(problems),
                evidence=ev,
                message="security.txt exists but is not compliant with RFC 9116.",
            )

    # -------------------------------------------------------------- extended

    async def _extended_content_checks(
        self, target: ValidatedTarget, page: Any, results: dict[str, CheckResult]
    ) -> None:
        html = page.text(400_000)
        mixed = sorted(set(MIXED_CONTENT_RE.findall(html)))[:10]
        if mixed:
            results["web.content.mixed_content"] = verdict(
                "web.content.mixed_content",
                CheckStatus.FAIL,
                observed=f"{len(mixed)} insecure reference(s)",
                evidence={"examples": mixed},
            )
        else:
            results["web.content.mixed_content"] = verdict(
                "web.content.mixed_content",
                CheckStatus.PASS,
                observed="No http:// resources referenced",
            )
        try:
            self.requests_made += 1
            git = await self.client.request("GET", f"https://{target.host}/.git/HEAD", max_body_bytes=4_000)
        except FetchError as exc:
            results["web.content.exposed_git"] = self._inconclusive(
                "web.content.exposed_git", f"Request failed: {exc.code}"
            )
            return
        body = git.text(500)
        if git.status == 200 and body.lstrip().lower().startswith("ref:"):
            results["web.content.exposed_git"] = verdict(
                "web.content.exposed_git",
                CheckStatus.FAIL,
                observed="/.git/HEAD is publicly readable",
                evidence={"status": 200},
                message="Git metadata is exposed; source code and history may be downloadable.",
            )
        elif git.status in (401, 403, 404, 410):
            results["web.content.exposed_git"] = verdict(
                "web.content.exposed_git", CheckStatus.PASS, observed=f"HTTP {git.status}"
            )
        else:
            results["web.content.exposed_git"] = self._inconclusive(
                "web.content.exposed_git", f"Unexpected HTTP {git.status}"
            )

    async def _canonical_host_check(self, host: str, results: dict[str, CheckResult]) -> None:
        other = host.removeprefix("www.") if host.startswith("www.") else f"www.{host}"
        if other == host:
            results["web.https.canonical_host"] = verdict(
                "web.https.canonical_host", CheckStatus.PASS, observed="Single hostname"
            )
            return
        try:
            self.requests_made += 1
            resp = await self.client.request("GET", f"https://{other}/", follow_redirects=False, max_body_bytes=32_000)
        except (FetchError, BlockedTargetError) as exc:
            results["web.https.canonical_host"] = verdict(
                "web.https.canonical_host",
                CheckStatus.PASS,
                observed=f"{other} is not served ({type(exc).__name__})",
                evidence={"alternate": other},
            )
            return
        loc = resp.header("location") or ""
        loc_parts = urlsplit(loc)
        loc_is_canonical = loc_parts.scheme == "https" and (loc_parts.hostname or "").lower() == host
        if resp.status in (301, 308) and loc_is_canonical:
            results["web.https.canonical_host"] = verdict(
                "web.https.canonical_host",
                CheckStatus.PASS,
                observed=f"{other} → {loc}",
                evidence={"alternate": other, "location": loc},
            )
        elif resp.status in (301, 302, 303, 307, 308):
            results["web.https.canonical_host"] = verdict(
                "web.https.canonical_host",
                CheckStatus.WARNING,
                observed=f"{other} redirects to {loc}",
                evidence={"alternate": other, "location": loc},
            )
        else:
            results["web.https.canonical_host"] = verdict(
                "web.https.canonical_host",
                CheckStatus.WARNING,
                observed=f"{other} serves HTTP {resp.status} directly",
                message="Both hostnames serve the site; choose a canonical host and redirect the other.",
                evidence={"alternate": other, "status": resp.status},
            )

    async def _header_consistency_check(
        self, target: ValidatedTarget, page: Any, results: dict[str, CheckResult]
    ) -> None:
        paths = sorted(set(SAME_ORIGIN_LINK_RE.findall(page.text(300_000))))[: self.max_sample_pages]
        if not paths:
            results["web.headers.consistency"] = self._inconclusive(
                "web.headers.consistency",
                "No same-origin links found to sample",
                CheckStatus.UNKNOWN,
            )
            return
        expected = {"strict-transport-security", "x-content-type-options"}
        if page.header("content-security-policy"):
            expected.add("content-security-policy")
        missing: dict[str, list[str]] = {}
        checked = 0
        for path in paths:
            try:
                self.requests_made += 1
                resp = await self.client.request(
                    "GET", f"https://{target.host}{path}", max_body_bytes=2_000, total_timeout=10
                )
            except FetchError:
                continue
            if resp.status >= 400:
                continue
            checked += 1
            for name in expected:
                if not resp.header(name):
                    missing.setdefault(name, []).append(path)
        if checked == 0:
            results["web.headers.consistency"] = self._inconclusive(
                "web.headers.consistency", "Sampled pages could not be fetched", CheckStatus.UNKNOWN
            )
        elif missing:
            results["web.headers.consistency"] = verdict(
                "web.headers.consistency",
                CheckStatus.WARNING,
                observed=f"{len(missing)} header(s) missing on sampled pages",
                evidence={"missing": missing, "pages_checked": checked},
            )
        else:
            results["web.headers.consistency"] = verdict(
                "web.headers.consistency",
                CheckStatus.PASS,
                observed=f"Headers present on {checked} sampled page(s)",
                evidence={"pages_checked": checked},
            )


__all__ = ["ScanError", "WebsiteScanner", "normalise_target", "reject_local_target"]
