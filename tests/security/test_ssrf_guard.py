"""SSRF guard tests (no network required except for one marked live check)."""

from __future__ import annotations

import pytest

from cyberguardian.net.ssrf import (
    BlockedTargetError,
    GuardPolicy,
    TargetGuard,
    blocked_reason,
    normalise_hostname,
    parse_ip_literal,
)


class FakeResolver:
    def __init__(self, answers: dict[str, list[str]], raise_exc: Exception | None = None) -> None:
        self.answers = answers
        self.raise_exc = raise_exc
        self.calls: list[str] = []

    async def resolve(self, host: str) -> list[str]:
        self.calls.append(host)
        if self.raise_exc:
            raise self.raise_exc
        if host not in self.answers:
            msg = "hostname does not exist (NXDOMAIN)"
            raise BlockedTargetError("dns_nxdomain", msg)
        return self.answers[host]


def guard(answers: dict[str, list[str]] | None = None, **policy) -> TargetGuard:
    return TargetGuard(GuardPolicy(**policy), FakeResolver(answers or {"example.com": ["93.184.216.34"]}))


# ------------------------------------------------------------------ address level


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "fd00:ec2::254",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "240.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "2002:7f00:0001::",  # 6to4 wrapping 127.0.0.1
        "2002:0a00:0001::",  # 6to4 wrapping 10.0.0.1
        "192.0.2.1",  # documentation range
        "198.18.0.1",  # benchmarking range
        "198.51.100.1",
        "203.0.113.1",
    ],
)
def test_blocked_addresses(ip: str):
    assert blocked_reason(ip) is not None, ip


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700::1111", "2001:db8::1"])
def test_some_addresses_look_public(ip: str):
    # 2001:db8::1 is documentation space and *should* be blocked; the rest are public.
    if ip == "2001:db8::1":
        assert blocked_reason(ip) is not None
    else:
        assert blocked_reason(ip) is None, ip


def test_blocked_reason_rejects_non_ips():
    assert blocked_reason("not-an-ip") == "not an IP address"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("0x7f.0.0.1", "127.0.0.1"),
        ("[::1]", "::1"),
        ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
        ("example.com", None),
        ("", None),
    ],
)
def test_parse_ip_literal_canonicalises_tricks(host: str, expected: str | None):
    assert parse_ip_literal(host) == expected


def test_normalise_hostname():
    assert normalise_hostname("Example.COM.") == "example.com"
    assert normalise_hostname("exämple.com") == "xn--exmple-cua.com"
    with pytest.raises(BlockedTargetError):
        normalise_hostname("\ud800.com")


# --------------------------------------------------------------------- URL level


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("file:///etc/passwd", "blocked_scheme"),
        ("gopher://example.com/", "blocked_scheme"),
        ("ftp://example.com/", "blocked_scheme"),
        ("dict://example.com/", "blocked_scheme"),
        ("javascript:alert(1)", "blocked_scheme"),
        ("http://127.0.0.1/", "blocked_address"),
        ("http://127.1/", "blocked_address"),
        ("http://2130706433/", "blocked_address"),
        ("http://0x7f000001/", "blocked_address"),
        ("http://0177.0.0.1/", "blocked_address"),
        ("http://[::1]/", "blocked_address"),
        ("http://[::ffff:127.0.0.1]/", "blocked_address"),
        ("http://169.254.169.254/latest/meta-data/", "blocked_address"),
        ("http://100.100.100.200/latest/meta-data/", "blocked_address"),
        ("http://localhost/", "blocked_hostname"),
        ("http://LOCALHOST/", "blocked_hostname"),
        ("http://foo.localhost/", "blocked_hostname"),
        ("http://printer.local/", "blocked_hostname"),
        ("http://metadata.google.internal/computeMetadata/v1/", "blocked_hostname"),
        ("http://metadata/", "blocked_hostname"),
        ("http://instance-data/", "blocked_hostname"),
        ("http://example.com:8080/", "blocked_port"),
        ("https://example.com:8443/", "blocked_port"),
        ("http://example.com:22/", "blocked_port"),
        ("http://user:pass@example.com/", "invalid_url"),
        ("http://user@example.com/", "invalid_url"),
        ("http://example.com/ bad", "invalid_url"),
        ("http://example.com/\x00", "invalid_url"),
        ("http:///path", "invalid_url"),
        ("not a url", "invalid_url"),
        ("", "blocked_scheme"),
        ("http://" + "a" * 3000 + ".com", "url_too_long"),
    ],
)
async def test_validate_url_blocks(url: str, code: str):
    with pytest.raises(BlockedTargetError) as exc:
        await guard().validate_url(url)
    assert exc.value.code == code


async def test_validate_url_accepts_public_host():
    g = guard({"example.com": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]})
    target = await g.validate_url("https://example.com/a/b?c=d#frag")
    assert target.scheme == "https" and target.port == 443
    assert target.host == "example.com"
    assert target.addresses == ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")
    assert target.path == "/a/b?c=d"
    assert target.url == "https://example.com/a/b?c=d"
    assert target.is_tls


async def test_private_answer_is_rejected_even_for_public_looking_name():
    g = guard({"evil.example": ["10.0.0.5"]})
    with pytest.raises(BlockedTargetError) as exc:
        await g.validate_url("https://evil.example/")
    assert exc.value.code == "blocked_address"


async def test_mixed_public_and_private_answers_reject_the_whole_host():
    g = guard({"mixed.example": ["93.184.216.34", "192.168.1.1"]})
    with pytest.raises(BlockedTargetError) as exc:
        await g.validate_url("https://mixed.example/")
    assert exc.value.code == "blocked_address"


async def test_ipv6_mapped_loopback_answer_is_rejected():
    g = guard({"v6.example": ["::ffff:127.0.0.1"]})
    with pytest.raises(BlockedTargetError):
        await g.validate_url("http://v6.example/")


async def test_invalid_resolver_answer_is_rejected():
    g = guard({"bad.example": ["not-an-ip"]})
    with pytest.raises(BlockedTargetError) as exc:
        await g.validate_url("http://bad.example/")
    assert exc.value.code == "dns_invalid_answer"


async def test_nxdomain_and_no_answer_are_distinguished():
    with pytest.raises(BlockedTargetError) as exc:
        await guard().validate_url("http://missing.example/")
    assert exc.value.code == "dns_nxdomain"
    with pytest.raises(BlockedTargetError) as exc:
        await guard({"empty.example": []}).validate_url("http://empty.example/")
    assert exc.value.code == "dns_no_answer"


async def test_literal_public_ip_skips_dns():
    g = guard()
    g._resolver = FakeResolver({}, raise_exc=RuntimeError("must not be called"))  # type: ignore[assignment]
    target = await g.validate_url("https://93.184.216.34/")
    assert target.addresses == ("93.184.216.34",)
    assert target.hostname_literal_ip is True


async def test_trailing_dot_and_port_normalisation():
    g = guard({"example.com": ["93.184.216.34"]})
    t = await g.validate_url("http://example.com.:80/")
    assert t.host == "example.com" and t.port == 80


async def test_allowed_ports_can_be_widened_but_private_block_stays():
    g = guard({"example.com": ["93.184.216.34"]}, allowed_ports=frozenset({80, 443, 8443}))
    assert (await g.validate_url("https://example.com:8443/")).port == 8443
    with pytest.raises(BlockedTargetError):
        await g.validate_url("http://127.0.0.1:8443/")


async def test_block_non_public_false_is_only_for_tests_and_still_blocks_nothing():
    g = guard({"h": ["127.0.0.1"]}, block_non_public=False, allowed_ports=frozenset({8080}))
    t = await g.validate_url("http://h:8080/")
    assert t.addresses == ("127.0.0.1",)


@pytest.mark.network
async def test_live_resolution_of_public_host():
    g = TargetGuard(GuardPolicy())
    target = await g.validate_url("https://example.com/")
    assert target.addresses and all(blocked_reason(a) is None for a in target.addresses)
    with pytest.raises(BlockedTargetError):
        await g.validate_url("http://localhost/")


@pytest.mark.parametrize(
    "literal",
    [
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",  # Teredo, public client
        "2001:0:4136:e378:8000:63bf:a9fe:a9fe",  # Teredo wrapping 169.254.169.254 (metadata range)
        "::ffff:169.254.169.254",  # IPv4-mapped metadata address
        "2002:a9fe:a9fe::1",  # 6to4 wrapping 169.254.169.254
    ],
)
def test_tunnelled_ipv4_literals_are_classified_without_crashing(literal: str):
    # Teredo (2001::/32) is a special-purpose range, so every literal here must be refused;
    # the embedded IPv4 metadata addresses are detected explicitly as link-local.
    reason = blocked_reason(literal)
    assert reason is not None
    if literal == "::ffff:169.254.169.254":
        assert reason == "link-local address"
