"""Website scanner tests with a canned HTTP client and DNS (no network)."""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cyberguardian.contracts import CheckStatus, Confidence, Severity
from cyberguardian.net.client import (
    FetchError,
    SafeHttpClient,
    SafeResponse,
    TlsInfo,
    TlsVerificationError,
)
from cyberguardian.net.ssrf import GuardPolicy, TargetGuard, ValidatedTarget
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.scoring import score_results
from cyberguardian.scanners.website import ScanError, WebsiteScanner, normalise_target
from tests.security.test_ssrf_guard import FakeResolver

HOST = "example.com"
PUBLIC = "93.184.216.34"


def make_cert(
    *,
    bits: int = 2048,
    days: int = 365,
    cn: str = HOST,
    sig: Any = hashes.SHA256,
    started_days_ago: int = 1,
) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=started_days_ago))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, sig())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def tls_ok(**kw) -> TlsInfo:
    return TlsInfo(version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", cert_pem=make_cert(**kw))


class FakeDns:
    def __init__(self, records: dict[str, list[str]] | None = None) -> None:
        self.records = records or {}
        self.queries: list[tuple[str, str]] = []

    async def query(self, name: str, rdtype: str) -> list[str]:
        self.queries.append((name, rdtype))
        return list(self.records.get((name, rdtype), []))


class FakeClient(SafeHttpClient):
    """Replays canned responses keyed by URL path/scheme."""

    def __init__(self, responses: dict[str, Any], *, default: Any = None) -> None:
        policy = GuardPolicy(min_request_interval=0)
        super().__init__(TargetGuard(policy, FakeResolver({HOST: [PUBLIC]})), policy)
        self.responses = responses
        self.default = default
        self.probe_result: str | None = None
        self.requested: list[str] = []

    async def request(self, method: str, url: str, **kw: Any) -> SafeResponse:
        self.requested.append(url)
        # Most specific (longest) matching key wins so that e.g. "security.txt" beats "https://".
        matches = [key for key in self.responses if key in url]
        if matches:
            resp = self.responses[max(matches, key=len)]
            if isinstance(resp, Exception):
                raise resp
            return resp
        if isinstance(self.default, Exception):
            raise self.default
        if self.default is None:
            raise FetchError("connection_failed", f"no canned response for {url}")
        return self.default

    async def probe_tls(
        self,
        target: ValidatedTarget,
        *,
        minimum_version: ssl.TLSVersion,
        maximum_version: ssl.TLSVersion,
    ) -> str | None:
        return self.probe_result


def resp(
    status: int = 200,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"<html>ok</html>",
    tls: TlsInfo | None = None,
) -> SafeResponse:
    return SafeResponse(
        status=status,
        reason="OK",
        header_list=headers or [("content-type", "text/html")],
        body=body,
        tls=tls if tls is not None else tls_ok(),
    )


def by_id(results: list[Any]) -> dict[str, Any]:
    return {r.check_id: r for r in results}


def scanner(client: FakeClient, dns: FakeDns | None = None) -> WebsiteScanner:
    return WebsiteScanner(client, dns or FakeDns())


# ------------------------------------------------------------------ target parsing


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("https://example.com/a?b=c", "example.com"),
        ("WWW.Example.com.", "www.example.com"),
        ("http://[2606:4700::1111]/", "2606:4700::1111"),
    ],
)
def test_normalise_target(raw: str, expected: str):
    assert normalise_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "  ",
        "ftp://x/",
        "http://",
        "a b.com",
        "javascript:alert(1)",
        "https://user:pw@host.com/",
    ],
)
def test_normalise_target_rejects(raw: str):
    with pytest.raises(ScanError) as exc:
        normalise_target(raw)
    assert exc.value.code == "invalid_target"


async def test_scan_refuses_blocked_targets():
    c = FakeClient({}, default=resp())
    c.guard = TargetGuard(GuardPolicy(), FakeResolver({}))  # production policy
    with pytest.raises(ScanError) as exc:
        await WebsiteScanner(c, FakeDns()).scan("localhost")
    assert exc.value.code in {"blocked_hostname", "blocked_address", "blocked_target"}
    assert c.requested == []


async def test_unresolvable_host_marks_checks_inconclusive():
    c = FakeClient({})
    results = by_id(await scanner(c, FakeDns()).scan("missing.example"))
    assert results["web.dns.records"].status is CheckStatus.FAIL
    assert results["web.https.available"].status is CheckStatus.FAIL
    assert results["web.headers.hsts"].status is CheckStatus.ERROR
    assert all(
        r.severity is None for cid, r in results.items() if cid not in ("web.dns.records", "web.https.available")
    )
    assert c.requested == []


async def test_every_check_is_returned_exactly_once():
    c = FakeClient(
        {
            "https://": resp(),
            "http://": resp(301, [("location", f"https://{HOST}/")]),
            "security.txt": resp(404),
        }
    )
    results = await scanner(c, FakeDns({(HOST, "A"): [PUBLIC]})).scan(HOST)
    assert [r.check_id for r in results] == [ch.id for ch in checks_for_scanner("website")]
    assert all(r.status in set(CheckStatus) for r in results)
    assert all(r.evidence is not None for r in results)


# --------------------------------------------------------------------- healthy site


HEALTHY_HEADERS = [
    ("strict-transport-security", "max-age=31536000; includeSubDomains"),
    ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "camera=(), microphone=()"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-site"),
    ("set-cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"),
    ("content-type", "text/html; charset=utf-8"),
]
HEALTHY_DNS = {
    (HOST, "A"): [PUBLIC],
    (HOST, "CAA"): ['0 issue "letsencrypt.org"'],
    (HOST, "TXT"): ["v=spf1 include:_spf.google.com -all"],
    (f"_dmarc.{HOST}", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    (f"default._domainkey.{HOST}", "TXT"): ["v=DKIM1; p=MIIBIjANBg"],
}


def healthy_client(**overrides: Any) -> FakeClient:
    responses = {
        "https://": resp(
            200,
            HEALTHY_HEADERS,
            b"<html><a href='/about'>x</a><script src='/app.js'></script></html>",
        ),
        "security.txt": resp(
            200,
            [("content-type", "text/plain")],
            b"Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n",
        ),
        ".git/HEAD": resp(404),
        "http://": resp(301, [("location", f"https://{HOST}/")]),
        "https://www.example.com/": resp(301, [("location", f"https://{HOST}/")]),
    }
    responses.update(overrides)
    return FakeClient(responses)


async def test_healthy_site_passes_transport_header_cookie_and_email_checks():
    c = healthy_client()
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))
    passing = [
        "web.dns.records",
        "web.dns.caa",
        "web.https.available",
        "web.https.redirect",
        "web.tls.certificate_valid",
        "web.tls.certificate_expiry",
        "web.tls.certificate_key",
        "web.tls.protocols",
        "web.headers.hsts",
        "web.headers.csp",
        "web.headers.x_content_type_options",
        "web.headers.referrer_policy",
        "web.headers.frame_protection",
        "web.headers.permissions_policy",
        "web.headers.cross_origin_policies",
        "web.cookies.secure_attributes",
        "web.email.spf",
        "web.email.dmarc",
        "web.email.dkim",
        "web.disclosure.security_txt",
    ]
    for cid in passing:
        assert results[cid].status is CheckStatus.PASS, f"{cid}: {results[cid].message} {results[cid].observed}"
    summary = score_results(list(results.values()))
    assert summary.score == 100, summary
    assert summary.coverage == 1.0
    assert results["web.headers.hsts"].evidence == {
        "max_age": 31536000,
        "include_subdomains": True,
        "preload": False,
    }
    assert results["web.cookies.secure_attributes"].evidence["cookies"] == [
        {"name": "sid", "secure": True, "httponly": True, "samesite": "lax"}
    ]
    assert "abc" not in str(results["web.cookies.secure_attributes"].model_dump()), (
        "cookie values must never appear in evidence"
    )


async def test_extended_checks_run_only_when_requested():
    c = healthy_client()
    basic = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))
    assert "web.content.mixed_content" not in basic
    assert not any(".git/HEAD" in u for u in c.requested)
    c2 = healthy_client()
    extended = by_id(await scanner(c2, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))
    assert extended["web.content.mixed_content"].status is CheckStatus.PASS
    assert extended["web.content.exposed_git"].status is CheckStatus.PASS
    assert extended["web.headers.consistency"].status in (CheckStatus.PASS, CheckStatus.UNKNOWN)
    assert extended["web.https.canonical_host"].status is CheckStatus.PASS
    assert extended["web.tls.chain_order"].status is CheckStatus.PASS
    assert any(".git/HEAD" in u for u in c2.requested)
    assert score_results(list(extended.values())).score == 100


async def test_cookie_values_never_leak_into_results():
    c = healthy_client(**{"https://": resp(200, [*HEALTHY_HEADERS, ("set-cookie", "token=SECRETVALUE123; Secure")])})
    results = await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST)
    assert "SECRETVALUE123" not in str([r.model_dump() for r in results])


# ------------------------------------------------------------------- header verdicts


async def _single(header_override: list[tuple[str, str]], check_id: str, dns: FakeDns | None = None):
    c = healthy_client(**{"https://": resp(200, header_override)})
    results = by_id(await scanner(c, dns or FakeDns(HEALTHY_DNS)).scan(HOST))
    return results[check_id]


async def test_missing_security_headers_fail_with_catalogue_severity():
    results = by_id(
        await scanner(
            healthy_client(**{"https://": resp(200, [("content-type", "text/html")])}),
            FakeDns(HEALTHY_DNS),
        ).scan(HOST)
    )
    for cid in (
        "web.headers.hsts",
        "web.headers.csp",
        "web.headers.x_content_type_options",
        "web.headers.frame_protection",
    ):
        assert results[cid].status is CheckStatus.FAIL, cid
        assert results[cid].severity is not None and results[cid].remediation is not None
    assert results["web.headers.hsts"].severity is Severity.HIGH
    assert results["web.headers.x_content_type_options"].severity is Severity.LOW
    assert results["web.headers.referrer_policy"].status is CheckStatus.WARNING
    assert results["web.headers.permissions_policy"].status is CheckStatus.WARNING
    assert results["web.headers.cross_origin_policies"].status is CheckStatus.WARNING
    assert results["web.headers.server_disclosure"].status is CheckStatus.PASS


async def test_weak_csp_and_short_hsts_are_warnings():
    r = await _single(
        [
            ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
            ("strict-transport-security", "max-age=86400"),
        ],
        "web.headers.csp",
    )
    assert r.status is CheckStatus.WARNING and r.evidence["weak_directives"] == ["unsafe-inline"]
    r = await _single([("strict-transport-security", "max-age=86400")], "web.headers.hsts")
    assert r.status is CheckStatus.WARNING and r.evidence["max_age"] == 86400


async def test_hsts_without_max_age_fails():
    r = await _single([("strict-transport-security", "includeSubDomains")], "web.headers.hsts")
    assert r.status is CheckStatus.FAIL


async def test_unsafe_referrer_policy_fails():
    r = await _single([("referrer-policy", "unsafe-url")], "web.headers.referrer_policy")
    assert r.status is CheckStatus.FAIL


async def test_frame_ancestors_in_csp_counts_as_protection():
    r = await _single(
        [("content-security-policy", "default-src 'self'; frame-ancestors 'none'")],
        "web.headers.frame_protection",
    )
    assert r.status is CheckStatus.PASS


async def test_server_version_disclosure_is_a_warning():
    r = await _single([("server", "nginx/1.18.0"), ("x-powered-by", "PHP/7.4")], "web.headers.server_disclosure")
    assert r.status is CheckStatus.WARNING and r.evidence == {
        "server": "nginx/1.18.0",
        "x_powered_by": "PHP/7.4",
    }
    r = await _single([("server", "cloudflare")], "web.headers.server_disclosure")
    assert r.status is CheckStatus.PASS


async def test_session_cookie_without_protection_fails():
    r = await _single([("set-cookie", "sessionid=1; Path=/")], "web.cookies.secure_attributes")
    assert r.status is CheckStatus.FAIL and "missing Secure" in r.observed and "missing HttpOnly" in r.observed
    r = await _single([("set-cookie", "theme=dark; Secure")], "web.cookies.secure_attributes")
    assert r.status is CheckStatus.WARNING  # non-session cookie missing SameSite only
    r = await _single([], "web.cookies.secure_attributes")
    assert r.status is CheckStatus.PASS


# ----------------------------------------------------------------------- TLS verdicts


async def test_certificate_expiring_soon_is_a_warning():
    c = healthy_client(**{"https://": resp(200, HEALTHY_HEADERS, tls=tls_ok(days=10))})
    r = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))["web.tls.certificate_expiry"]
    assert r.status is CheckStatus.WARNING and 9 <= r.evidence["days_remaining"] <= 10


async def test_weak_certificate_key_fails():
    c = healthy_client(**{"https://": resp(200, HEALTHY_HEADERS, tls=tls_ok(bits=1024))})
    r = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))["web.tls.certificate_key"]
    assert r.status is CheckStatus.FAIL and r.evidence["key_size"] == 1024


async def test_deprecated_tls_accepted_fails_extended_probe():
    c = healthy_client(
        **{
            "https://": resp(
                200,
                HEALTHY_HEADERS,
                tls=TlsInfo(version="TLSv1.2", cipher="ECDHE", cert_pem=make_cert()),
            )
        }
    )
    c.probe_result = "TLSv1"
    r = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))["web.tls.protocols"]
    assert r.status is CheckStatus.FAIL and r.evidence["tls1_0_accepted"] is True


async def test_expired_certificate_reports_evidence_and_fails():
    expired = TlsInfo(version="TLSv1.3", cipher="x", cert_pem=make_cert(days=-5, started_days_ago=400))
    err = TlsVerificationError(expired, "certificate has expired")
    err.tls.verification_error_code = 10
    c = healthy_client(**{"https://": err})
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))
    assert results["web.https.available"].status is CheckStatus.FAIL
    assert results["web.tls.certificate_valid"].status is CheckStatus.FAIL
    assert results["web.tls.certificate_valid"].evidence["verify_code"] == 10
    assert results["web.tls.certificate_expiry"].status is CheckStatus.FAIL
    assert results["web.headers.hsts"].status is CheckStatus.ERROR
    assert results["web.headers.hsts"].severity is None
    assert results["web.https.redirect"].status is CheckStatus.PASS  # still evaluated


async def test_untrusted_chain_fails_chain_check_when_extended():
    err = TlsVerificationError(tls_ok(), "unable to get local issuer certificate")
    err.tls.verification_error_code = 2
    c = healthy_client(**{"https://": err})
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))
    assert results["web.tls.chain_order"].status is CheckStatus.FAIL
    assert results["web.tls.certificate_key"].status is CheckStatus.PASS


async def test_https_connection_failure_is_critical_finding():
    c = healthy_client(**{"https://": FetchError("connection_failed", "refused")})
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))
    assert (
        results["web.https.available"].status is CheckStatus.FAIL
        and results["web.https.available"].severity is Severity.CRITICAL
    )
    assert results["web.tls.certificate_valid"].status is CheckStatus.ERROR


async def test_server_error_marks_availability_inconclusive():
    c = healthy_client(**{"https://": resp(503)})
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST))
    assert results["web.https.available"].status is CheckStatus.ERROR


# --------------------------------------------------------------------- redirect checks


async def test_http_served_without_redirect_fails():
    r = by_id(await scanner(healthy_client(**{"http://": resp(200)}), FakeDns(HEALTHY_DNS)).scan(HOST))[
        "web.https.redirect"
    ]
    assert r.status is CheckStatus.FAIL and r.severity is Severity.HIGH


async def test_http_redirecting_to_other_host_fails():
    r = by_id(
        await scanner(
            healthy_client(**{"http://": resp(301, [("location", "https://evil.example/")])}),
            FakeDns(HEALTHY_DNS),
        ).scan(HOST)
    )["web.https.redirect"]
    assert r.status is CheckStatus.FAIL


async def test_temporary_redirect_is_warning_and_closed_port_80_passes():
    r = by_id(
        await scanner(
            healthy_client(**{"http://": resp(302, [("location", f"https://{HOST}/")])}),
            FakeDns(HEALTHY_DNS),
        ).scan(HOST)
    )["web.https.redirect"]
    assert r.status is CheckStatus.WARNING
    r = by_id(
        await scanner(
            healthy_client(**{"http://": FetchError("connection_failed", "refused")}),
            FakeDns(HEALTHY_DNS),
        ).scan(HOST)
    )["web.https.redirect"]
    assert r.status is CheckStatus.PASS and "not served" in r.observed


# ---------------------------------------------------------------------- email checks


async def _email(txt: list[str], dmarc: list[str], check: str):
    dns = FakeDns({(HOST, "A"): [PUBLIC], (HOST, "TXT"): txt, (f"_dmarc.{HOST}", "TXT"): dmarc})
    return by_id(await scanner(healthy_client(), dns).scan(HOST))[check]


async def test_spf_variants():
    assert (await _email([], [], "web.email.spf")).status is CheckStatus.FAIL
    assert (await _email(["v=spf1 -all"], [], "web.email.spf")).status is CheckStatus.PASS
    r = await _email(["v=spf1 ~all"], [], "web.email.spf")
    assert r.status is CheckStatus.WARNING and r.severity is Severity.LOW
    r = await _email(["v=spf1 +all"], [], "web.email.spf")
    assert r.status is CheckStatus.FAIL and r.severity is Severity.CRITICAL
    r = await _email(["v=spf1 a -all", "v=spf1 mx -all"], [], "web.email.spf")
    assert r.status is CheckStatus.FAIL and "Multiple" in r.message
    r = await _email(
        ["v=spf1 " + " ".join(f"include:h{i}.example" for i in range(12)) + " -all"],
        [],
        "web.email.spf",
    )
    assert r.status is CheckStatus.WARNING


async def test_dmarc_variants():
    assert (await _email([], [], "web.email.dmarc")).status is CheckStatus.FAIL
    assert (await _email([], ["v=DMARC1; p=none"], "web.email.dmarc")).status is CheckStatus.WARNING
    assert (await _email([], ["v=DMARC1; p=quarantine"], "web.email.dmarc")).status is CheckStatus.PASS


async def test_dkim_found_vs_missing():
    dns = FakeDns({(HOST, "A"): [PUBLIC], (f"selector2._domainkey.{HOST}", "TXT"): ["v=DKIM1; k=rsa; p=abc"]})
    r = by_id(await scanner(healthy_client(), dns).scan(HOST))["web.email.dkim"]
    assert r.status is CheckStatus.PASS and r.evidence["selectors_found"] == ["selector2"]
    r = await _email(["v=spf1 -all"], [], "web.email.dkim")
    assert r.status is CheckStatus.WARNING and r.confidence is Confidence.LOW


# ------------------------------------------------------------------ security.txt


async def test_security_txt_variants():
    body = b"Contact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\n"
    assert (
        by_id(
            await scanner(
                healthy_client(**{"security.txt": resp(200, [("content-type", "text/plain")], body)}),
                FakeDns(HEALTHY_DNS),
            ).scan(HOST)
        )["web.disclosure.security_txt"].status
        is CheckStatus.PASS
    )
    expired = b"Contact: mailto:sec@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    r = by_id(
        await scanner(
            healthy_client(**{"security.txt": resp(200, [("content-type", "text/plain")], expired)}),
            FakeDns(HEALTHY_DNS),
        ).scan(HOST)
    )["web.disclosure.security_txt"]
    assert r.status is CheckStatus.WARNING and r.evidence["expired"] is True
    assert (
        by_id(await scanner(healthy_client(**{"security.txt": resp(404)}), FakeDns(HEALTHY_DNS)).scan(HOST))[
            "web.disclosure.security_txt"
        ].status
        is CheckStatus.WARNING
    )
    assert (
        by_id(
            await scanner(healthy_client(**{"security.txt": FetchError("timeout", "t")}), FakeDns(HEALTHY_DNS)).scan(
                HOST
            )
        )["web.disclosure.security_txt"].status
        is CheckStatus.ERROR
    )


# ---------------------------------------------------------------------- extended


async def test_mixed_content_and_exposed_git_fail():
    html = b"<html><script src='http://cdn.example/app.js'></script><img src=\"http://img.example/x.png\"></html>"
    c = healthy_client(
        **{
            "https://": resp(200, HEALTHY_HEADERS, html),
            ".git/HEAD": resp(200, body=b"ref: refs/heads/main"),
        }
    )
    results = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))
    assert results["web.content.mixed_content"].status is CheckStatus.FAIL
    assert results["web.content.mixed_content"].evidence["examples"] == [
        "cdn.example/app.js",
        "img.example/x.png",
    ]
    assert (
        results["web.content.exposed_git"].status is CheckStatus.FAIL
        and results["web.content.exposed_git"].severity is Severity.HIGH
    )


async def test_header_consistency_flags_pages_missing_headers():
    html = b"<html><a href='/a'>a</a><a href='/b'>b</a></html>"
    c = healthy_client(**{"https://": resp(200, HEALTHY_HEADERS, html)})
    c.responses[f"{HOST}/a"] = resp(200, [("content-type", "text/html")])
    c.responses[f"{HOST}/b"] = resp(200, HEALTHY_HEADERS)
    r = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))["web.headers.consistency"]
    assert r.status is CheckStatus.WARNING and "/a" in r.evidence["missing"]["strict-transport-security"]


async def test_canonical_host_serving_both_is_warning():
    c = healthy_client(**{"https://www.example.com/": resp(200, HEALTHY_HEADERS)})
    c.guard = TargetGuard(
        GuardPolicy(min_request_interval=0),
        FakeResolver({HOST: [PUBLIC], "www.example.com": [PUBLIC]}),
    )
    r = by_id(await scanner(c, FakeDns(HEALTHY_DNS)).scan(HOST, extended=True))["web.https.canonical_host"]
    assert r.status is CheckStatus.WARNING


async def test_broken_site_scores_low_and_has_findings():
    c = healthy_client(
        **{
            "https://": resp(200, [("content-type", "text/html")]),
            "http://": resp(200),
            "security.txt": resp(404),
        }
    )
    results = await scanner(c, FakeDns({(HOST, "A"): [PUBLIC]})).scan(HOST)
    summary = score_results(results)
    assert summary.score < 40
    assert summary.severity_counts.get("high", 0) >= 4
    assert summary.severity_counts.get("critical", 0) == 0


@pytest.mark.network
async def test_live_scan_of_example_com():
    client = SafeHttpClient()
    results = await WebsiteScanner(client).scan("example.com")
    ids = by_id(results)
    assert ids["web.dns.records"].status is CheckStatus.PASS
    assert ids["web.https.available"].status is CheckStatus.PASS
    assert ids["web.tls.certificate_valid"].status is CheckStatus.PASS
    # example.com is served over plain HTTP without redirecting (verified with curl); the
    # scanner must report a *verdict* for it, and the verdict must come with remediation advice.
    assert ids["web.https.redirect"].status in (CheckStatus.PASS, CheckStatus.FAIL)
    if ids["web.https.redirect"].status is CheckStatus.FAIL:
        assert ids["web.https.redirect"].remediation is not None
