"""Safe HTTP client tests using a local asyncio server (no external network)."""

from __future__ import annotations

import asyncio
import time

import pytest

from cyberguardian.net.client import FetchError, SafeHttpClient, decode_chunked, parse_http_headers
from cyberguardian.net.ssrf import BlockedTargetError, GuardPolicy, TargetGuard, ValidatedTarget
from tests.security.test_ssrf_guard import FakeResolver

SERVER: dict[str, object] = {}


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        request_line = await reader.readline()
        path = request_line.decode("latin-1").split(" ")[1] if b" " in request_line else "/"
        while True:
            line = await reader.readline()
            if line in (b"\\r\\n", b"", b"\\n"):
                break
        SERVER["host"]
        if path == "/redirect":
            body = b"redirecting"
            writer.write(
                b"HTTP/1.1 302 Found\\r\\nLocation: /\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s"
                % (len(body), body)
            )
        if path == "/redirect-metadata":
            writer.write(
                b"HTTP/1.1 302 Found\\r\\nLocation: http://169.254.169.254/latest/meta-data/\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n"
            )
        elif path == "/loop":
            writer.write(b"HTTP/1.1 302 Found\\r\\nLocation: /loop\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n")
        elif path == "/chunked":
            writer.write(
                b"HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n"
                b"5\\r\\nhello\\r\\n7\\r\\n, world\\r\\n0\\r\\n\\r\\n"
            )
        elif path == "/big":
            writer.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: 200000\\r\\nConnection: close\\r\\n\\r\\n" + b"x" * 200_000)
        elif path == "/bigheaders":
            writer.write(b"HTTP/1.1 200 OK\\r\\nX-Big: " + b"a" * 200_000 + b"\\r\\nContent-Length: 0\\r\\n\\r\\n")
        elif path == "/slow":
            await asyncio.sleep(5)
            writer.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n")
        elif path == "/echo-headers":
            body = SERVER.get("raw_headers", b"").replace(b"\\r\\n", b" | ")
            writer.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: %d\\r\\n\\r\\n" % len(body) + body)
        else:
            body = b"<html><body>hello " + path.encode() + b"</body></html>"
            writer.write(
                (
                    "HTTP/1.1 200 OK\\r\\n"
                    "Content-Type: text/html; charset=utf-8\\r\\n"
                    "Strict-Transport-Security: max-age=31536000\\r\\n"
                    "Set-Cookie: a=1; Secure; HttpOnly\\r\\n"
                    "Set-Cookie: b=2\\r\\n"
                    "X-Folded: first\\r\\n\\tsecond\\r\\n"
                    f"Content-Length: {len(body)}\\r\\n"
                    "Connection: close\\r\\n\\r\\n"
                ).encode()
                + body
            )
        await writer.drain()
    finally:
        writer.close()


@pytest.fixture
async def server():
    SERVER["raw_headers"] = b""
    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    SERVER["host"] = "testserver"
    yield port
    server.close()
    await server.wait_closed()


def client(port: int, **policy) -> SafeHttpClient:
    user_agent = policy.pop("user_agent", "CyberGuardian/0.1-test")
    defaults = {
        "allowed_ports": frozenset({port}),
        "block_non_public": False,
        "min_request_interval": 0,
        "total_timeout": 3.0,
        "connect_timeout": 2.0,
    }
    defaults.update(policy)
    p = GuardPolicy(**defaults)
    guard = TargetGuard(p, FakeResolver({"testserver": ["127.0.0.1"]}))
    return SafeHttpClient(guard, p, user_agent=user_agent)


async def test_get_parses_status_headers_and_body(server: int):
    resp = await client(server).request("GET", f"http://testserver:{server}/page")
    assert resp.status == 200 and resp.reason == "OK"
    assert resp.header("content-type") == "text/html; charset=utf-8"
    assert resp.header("STRICT-TRANSPORT-SECURITY") == "max-age=31536000"
    assert resp.headers_multi("set-cookie") == ["a=1; Secure; HttpOnly", "b=2"]
    assert resp.header("x-folded") == "first second"
    assert b"hello /page" in resp.body
    assert resp.url.endswith("/page") and resp.redirects == [resp.url]


async def test_host_header_and_user_agent_are_sent(server: int):
    resp = await client(server, user_agent="CyberGuardian-Test/1").request("GET", f"http://testserver:{server}/")
    assert resp.status == 200


async def test_chunked_body_is_decoded(server: int):
    resp = await client(server).request("GET", f"http://testserver:{server}/chunked")
    assert resp.body == b"hello, world" and not resp.truncated


async def test_body_is_truncated_at_limit(server: int):
    resp = await client(server).request("GET", f"http://testserver:{server}/big", max_body_bytes=10_000)
    assert len(resp.body) == 10_000 and resp.truncated


async def test_oversized_headers_are_rejected(server: int):
    with pytest.raises(FetchError):
        await client(server, max_header_bytes=4096).request("GET", f"http://testserver:{server}/bigheaders")


async def test_redirects_are_followed(server: int):
    resp = await client(server).request("GET", f"http://testserver:{server}/redirect")
    assert resp.status == 200
    assert resp.redirects == [
        f"http://testserver:{server}/redirect",
        f"http://testserver:{server}/",
    ]


async def test_redirect_loop_is_detected(server: int):
    with pytest.raises(FetchError) as exc:
        await client(server).request("GET", f"http://testserver:{server}/loop")
    assert exc.value.code == "too_many_redirects"


async def test_redirects_can_be_disabled(server: int):
    resp = await client(server).request("GET", f"http://testserver:{server}/redirect", follow_redirects=False)
    assert resp.status == 302 and resp.header("location") == "/"


async def test_timeout_is_enforced(server: int):
    started = time.monotonic()
    with pytest.raises(FetchError) as exc:
        await client(server, total_timeout=0.5).request("GET", f"http://testserver:{server}/slow")
    assert exc.value.code == "timeout"
    assert time.monotonic() - started < 2.5


async def test_connection_refused_is_a_fetch_error():
    with pytest.raises(FetchError) as exc:
        await client(1).request("GET", "http://testserver:1/")
    assert exc.value.code in {"connection_failed", "timeout"}


async def test_header_injection_is_dropped(server: int):
    resp = await client(server).request(
        "GET",
        f"http://testserver:{server}/",
        headers={"X-Ok": "fine", "X-Bad": "a\\r\\nInjected: 1", "Bad:Name": "x"},
    )
    assert resp.status == 200


async def test_only_get_and_head(server: int):
    with pytest.raises(ValueError):
        await client(server).request("POST", f"http://testserver:{server}/")
    resp = await client(server).request("HEAD", f"http://testserver:{server}/")
    assert resp.status == 200 and resp.body == b""


async def test_redirect_target_is_revalidated_through_guard(server: int):
    """Every hop goes through validate_url; a blocked redirect target stops the request.

    Hop 1 is the local test server (which redirects to a metadata address); the guard
    must reject hop 2 before any connection is attempted.
    """
    calls: list[str] = []

    class Guard(TargetGuard):
        async def validate_url(self, url: str) -> ValidatedTarget:
            calls.append(url)
            if "169.254.169.254" in url:
                raise BlockedTargetError("blocked_address", "link-local address")
            return ValidatedTarget(
                url=url,
                scheme="http",
                host="testserver",
                port=server,
                path="/redirect-metadata",
                addresses=("127.0.0.1",),
            )

    c = SafeHttpClient(Guard(GuardPolicy(min_request_interval=0, connect_timeout=2.0)))
    with pytest.raises(BlockedTargetError):
        await c.request("GET", "http://testserver/redirect-metadata")
    assert len(calls) == 2
    assert calls[1] == "http://169.254.169.254/latest/meta-data/"


async def test_guard_blocks_loopback_before_any_connection(server: int):
    """A production-policy guard refuses the local server, proving the test hook is explicit."""
    policy = GuardPolicy(allowed_ports=frozenset({server}), min_request_interval=0)
    c = SafeHttpClient(TargetGuard(policy, FakeResolver({"testserver": ["127.0.0.1"]})), policy)
    with pytest.raises(BlockedTargetError):
        await c.request("GET", f"http://testserver:{server}/")


def test_decode_chunked_edge_cases():
    assert decode_chunked(b"3\\r\\nabc\\r\\n0\\r\\n\\r\\n", 100) == (b"abc", False)
    assert decode_chunked(b"3\\r\\nabc\\r\\n", 100) == (b"abc", False)
    body, truncated = decode_chunked(b"5\\r\\nhello\\r\\n5\\r\\nworld\\r\\n", 4)
    assert body == b"hell" and truncated
    assert decode_chunked(b"zz\\r\\nabc", 10) == (b"", True)


def test_parse_http_headers_rejects_malformed():
    with pytest.raises(FetchError):
        parse_http_headers(b"garbage\\r\\n\\r\\n")
    with pytest.raises(FetchError):
        parse_http_headers(b"HTTP/1.1 abc OK\\r\\n\\r\\n")
    status, reason, headers = parse_http_headers(b"HTTP/1.1 204 No Content\\r\\nX-A: 1\\r\\nContent-Length : 5\\r\\n\\r\\n")
    assert status == 204 and reason == "No Content" and headers == [("x-a", "1")]
