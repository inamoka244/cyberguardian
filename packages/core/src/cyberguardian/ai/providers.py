"""Provider-independent AI adapters implemented over plain HTTP (no vendor SDKs).

Every provider exposes the same tiny interface so the rest of the system never
mentions a vendor. API keys live only in the backend process and are sent solely
to the configured provider endpoint.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from cyberguardian.contracts.enums import AIProviderKind

DEFAULT_TIMEOUT = 60.0
MAX_RESPONSE_BYTES = 1_000_000


class ProviderError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class ProviderResult:
    text: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    latency_ms: int = 0


class AIProvider(Protocol):
    kind: AIProviderKind
    model: str

    async def complete(
        self, messages: list[dict[str, str]], *, json_mode: bool = True, max_tokens: int = 1200
    ) -> ProviderResult: ...

    async def test_connection(self) -> tuple[bool, str]: ...


def _check_base_url(url: str, *, allow_plain_http_loopback: bool = True) -> str:
    parsed = httpx.URL(url)
    if parsed.scheme not in ("http", "https"):
        msg = "base URL must use http or https"
        raise ValueError(msg)
    if parsed.scheme == "http":
        host = parsed.host or ""
        loopback = host in ("127.0.0.1", "localhost", "::1") or host.endswith(".localhost")
        if not (allow_plain_http_loopback and loopback):
            msg = "plain http is only allowed for loopback addresses; use https"
            raise ValueError(msg)
    return str(parsed).rstrip("/")


class _HttpProviderBase:
    kind: AIProviderKind
    model: str

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = _check_base_url(base_url)
        self.timeout = timeout
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout, connect=min(10.0, self.timeout)),
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json"}

    def _request_body(self, messages: list[dict[str, str]], *, json_mode: bool, max_tokens: int) -> dict[str, Any]:
        raise NotImplementedError

    def _extract(self, data: dict[str, Any]) -> tuple[str, str, int | None, int | None]:
        raise NotImplementedError

    async def complete(
        self, messages: list[dict[str, str]], *, json_mode: bool = True, max_tokens: int = 1200
    ) -> ProviderResult:
        started = time.monotonic()
        try:
            resp = await self.http().post(
                self._endpoint(),
                json=self._request_body(messages, json_mode=json_mode, max_tokens=max_tokens),
                headers=self._headers(),
            )
        except httpx.TimeoutException as exc:
            msg = f"{self.kind.value} request timed out after {self.timeout:.0f}s"
            raise ProviderError("timeout", msg) from exc
        except httpx.HTTPError as exc:
            msg = f"could not reach {self.kind.value} endpoint: {exc.__class__.__name__}"
            raise ProviderError("unreachable", msg) from exc
        if len(resp.content) > MAX_RESPONSE_BYTES:
            msg = "provider response exceeded the size limit"
            raise ProviderError("response_too_large", msg)
        if resp.status_code in (401, 403):
            msg = "provider rejected the API key"
            raise ProviderError("auth", msg)
        if resp.status_code == 404:
            msg = "model or endpoint not found (404)"
            raise ProviderError("not_found", msg)
        if resp.status_code == 429:
            msg = "provider rate limit reached (429)"
            raise ProviderError("rate_limited", msg)
        if resp.status_code >= 400:
            msg = f"provider returned HTTP {resp.status_code}"
            raise ProviderError("http_error", msg)
        try:
            data = resp.json()
        except ValueError as exc:
            msg = "provider returned non-JSON output"
            raise ProviderError("bad_response", msg) from exc
        text, model, pt, ct = self._extract(data)
        return ProviderResult(
            text=text,
            model=model,
            prompt_tokens=pt,
            completion_tokens=ct,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    async def test_connection(self) -> tuple[bool, str]:
        try:
            result = await asyncio.wait_for(
                self.complete(
                    [{"role": "user", "content": 'Reply with the JSON object {"ok": true}.'}],
                    max_tokens=20,
                ),
                timeout=min(self.timeout, 30.0),
            )
        except (TimeoutError, ProviderError) as exc:
            return False, str(exc)
        except Exception as exc:
            return False, f"{exc.__class__.__name__}: {exc}"
        return True, f"Model {result.model} answered in {result.latency_ms} ms"

    def _endpoint(self) -> str:
        raise NotImplementedError


class OllamaProvider(_HttpProviderBase):
    kind = AIProviderKind.OLLAMA

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "llama3.1",
        *,
        timeout: float = DEFAULT_TIMEOUT,
        num_ctx: int = 8192,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(base_url, timeout=timeout, transport=transport)
        self.model = model
        self.num_ctx = num_ctx

    def _endpoint(self) -> str:
        return f"{self.base_url}/api/chat"

    def _request_body(self, messages: list[dict[str, str]], *, json_mode: bool, max_tokens: int) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.2, "num_ctx": self.num_ctx, "num_predict": max_tokens},
        }
        if json_mode:
            body["format"] = "json"
        return body

    def _extract(self, data: dict[str, Any]) -> tuple[str, str, int | None, int | None]:
        if "error" in data:
            msg = f"Ollama error: {data['error']}"
            raise ProviderError("provider_error", msg)
        message = data.get("message") or {}
        return (
            str(message.get("content") or ""),
            str(data.get("model") or self.model),
            data.get("prompt_eval_count"),
            data.get("eval_count"),
        )

    async def test_connection(self) -> tuple[bool, str]:
        try:
            resp = await self.http().get(f"{self.base_url}/api/tags")
        except httpx.HTTPError as exc:
            return False, f"Ollama is not reachable at {self.base_url} ({exc.__class__.__name__})"
        if resp.status_code != 200:
            return False, f"Ollama returned HTTP {resp.status_code}"
        models = [m.get("name") for m in (resp.json().get("models") or [])]
        if self.model not in models and not any(str(m).startswith(self.model + ":") for m in models if m):
            return (
                False,
                f"Model '{self.model}' is not pulled. Available: {', '.join(str(m) for m in models) or 'none'}",
            )
        return True, f"Ollama reachable at {self.base_url}; model {self.model} available"


class OpenAICompatibleProvider(_HttpProviderBase):
    """Works with OpenAI, Azure OpenAI (compatible mode), Groq, Mistral, DeepSeek, OpenRouter, vLLM, LM Studio, …"""

    kind = AIProviderKind.OPENAI_COMPATIBLE

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(base_url, timeout=timeout, transport=transport)
        self.api_key = api_key
        self.model = model

    def _headers(self) -> dict[str, str]:
        return {**super()._headers(), "Authorization": f"Bearer {self.api_key}"}

    def _endpoint(self) -> str:
        return f"{self.base_url}/chat/completions"

    def _request_body(self, messages: list[dict[str, str]], *, json_mode: bool, max_tokens: int) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": max_tokens,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    def _extract(self, data: dict[str, Any]) -> tuple[str, str, int | None, int | None]:
        choices = data.get("choices") or []
        if not choices:
            msg = "provider returned no choices"
            raise ProviderError("bad_response", msg)
        message = choices[0].get("message") or {}
        usage = data.get("usage") or {}
        return (
            str(message.get("content") or ""),
            str(data.get("model") or self.model),
            usage.get("prompt_tokens"),
            usage.get("completion_tokens"),
        )


class AnthropicProvider(_HttpProviderBase):
    kind = AIProviderKind.ANTHROPIC

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "claude-sonnet-4-5",
        base_url: str = "https://api.anthropic.com",
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(base_url, timeout=timeout, transport=transport)
        self.api_key = api_key
        self.model = model

    def _headers(self) -> dict[str, str]:
        return {**super()._headers(), "x-api-key": self.api_key, "anthropic-version": "2023-06-01"}

    def _endpoint(self) -> str:
        return f"{self.base_url}/v1/messages"

    def _request_body(self, messages: list[dict[str, str]], *, json_mode: bool, max_tokens: int) -> dict[str, Any]:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = [
            {"role": "user" if m["role"] == "user" else "assistant", "content": m["content"]}
            for m in messages
            if m["role"] != "system"
        ]
        if json_mode:
            system = (system + "\n\nRespond with a single JSON object only. No prose outside the JSON.").strip()
        return {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": 0.2,
            "system": system,
            "messages": convo,
        }

    def _extract(self, data: dict[str, Any]) -> tuple[str, str, int | None, int | None]:
        parts = data.get("content") or []
        text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
        usage = data.get("usage") or {}
        return (
            text,
            str(data.get("model") or self.model),
            usage.get("input_tokens"),
            usage.get("output_tokens"),
        )


__all__ = [
    "AIProvider",
    "AnthropicProvider",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "ProviderError",
    "ProviderResult",
]
