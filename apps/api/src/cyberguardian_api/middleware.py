"""HTTP middleware: request IDs, security headers, body-size limits, origin checks and rate limits."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger("cyberguardian.http")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        started = time.monotonic()
        request_id = (
            request.headers.get("x-request-id")
            or f"req_{int(started * 1000) % 10_000_000:07d}_{id(request) & 0xFFFF:04x}"
        )
        request.state.request_id = request_id
        length = request.headers.get("content-length")
        limit = request.app.state.settings.max_request_bytes
        if length and length.isdigit() and int(length) > limit:
            return JSONResponse(
                {
                    "detail": f"Request body exceeds the {limit}-byte limit",
                    "request_id": request_id,
                },
                status_code=413,
            )
        response = await call_next(request)
        duration_ms = (time.monotonic() - started) * 1000
        response.headers["X-Request-Id"] = request_id
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/"):
            logger.info(
                "request",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": round(duration_ms, 1),
                    "request_id": request_id,
                },
            )
        return response


class OriginMiddleware(BaseHTTPMiddleware):
    """CSRF defence for non-browser clients: state-changing requests carrying an Origin
    header must come from an allowed origin. Same-origin requests (Next.js server) carry none."""

    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            allowed = set(request.app.state.settings.cors_origins)
            host = request.headers.get("host", "")
            if origin:
                origin_host = urlsplit(origin).netloc
                if origin not in allowed and origin_host != host:
                    return JSONResponse({"detail": "Origin not allowed"}, status_code=403)
        return await call_next(request)


class RateLimiter:
    """Token bucket per (client, group). In-memory; suitable for single-process deployments."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._buckets: dict[tuple[str, str], tuple[float, float]] = {}
        self._lock = asyncio.Lock()

    async def allow(self, key: str, group: str, per_minute: int) -> bool:
        if not self.enabled:
            return True
        now = time.monotonic()
        capacity = float(per_minute)
        refill = per_minute / 60.0
        async with self._lock:
            tokens, last = self._buckets.get((key, group), (capacity, now))
            tokens = min(capacity, tokens + (now - last) * refill)
            if tokens < 1:
                self._buckets[(key, group)] = (tokens, now)
                return False
            self._buckets[(key, group)] = (tokens - 1, now)
            return True

    async def reset(self) -> None:
        async with self._lock:
            self._buckets.clear()


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        path = request.url.path
        if not path.startswith("/api/") or path.endswith("/health"):
            return await call_next(request)
        state = request.app.state
        cfg = state.settings.ratelimit
        client = request.client.host if request.client else "unknown"
        group = (
            "ai" if "/ai/" in path else "scans" if path.endswith("/scans") and request.method == "POST" else "default"
        )
        per_minute = {"ai": cfg.per_minute_ai, "scans": cfg.per_minute_scans}.get(group, cfg.per_minute_default)
        if not await state.rate_limiter.allow(client, group, per_minute):
            response = JSONResponse({"detail": "Rate limit exceeded. Slow down and retry later."}, status_code=429)
            response.headers["Retry-After"] = "10"
            return response
        return await call_next(request)


def register_middleware(app: Any) -> None:
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(OriginMiddleware)
    app.add_middleware(RequestContextMiddleware)


__all__ = ["SECURITY_HEADERS", "RateLimiter", "register_middleware"]
