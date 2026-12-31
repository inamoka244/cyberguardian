"""Application factory for the CyberGuardian API server."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from cyberguardian import __version__
from cyberguardian.ai import AIService, AnthropicProvider, OllamaProvider, OpenAICompatibleProvider
from cyberguardian.config import Settings
from cyberguardian.crypto import SecretBox
from cyberguardian.storage import build_storage
from cyberguardian_api.middleware import RateLimiter, register_middleware
from cyberguardian_api.services import AppState, PairingService

logger = logging.getLogger("cyberguardian.api")


def build_ai_service(settings: Settings, ai_settings: Any = None) -> AIService:
    """Create the AI service from settings; AI settings may have been updated at runtime (stored)."""
    ai = ai_settings or settings.ai
    provider: OllamaProvider | OpenAICompatibleProvider | AnthropicProvider | None = None
    try:
        if ai.default_provider.value == "ollama":
            provider = OllamaProvider(
                base_url=ai.ollama.base_url,
                model=ai.ollama.model,
                timeout=ai.ollama.timeout,
                num_ctx=ai.ollama.num_ctx,
            )
        elif ai.default_provider.value == "openai_compatible" and ai.openai_compatible.api_key:
            key = (
                ai.openai_compatible.api_key.get_secret_value()
                if hasattr(ai.openai_compatible.api_key, "get_secret_value")
                else str(ai.openai_compatible.api_key)
            )
            provider = OpenAICompatibleProvider(
                base_url=ai.openai_compatible.base_url,
                api_key=key,
                model=ai.openai_compatible.model,
                timeout=ai.openai_compatible.timeout,
            )
        elif ai.default_provider.value == "anthropic" and ai.anthropic.api_key:
            key = (
                ai.anthropic.api_key.get_secret_value()
                if hasattr(ai.anthropic.api_key, "get_secret_value")
                else str(ai.anthropic.api_key)
            )
            provider = AnthropicProvider(
                api_key=key,
                model=ai.anthropic.model,
                base_url=ai.anthropic.base_url,
                timeout=ai.anthropic.timeout,
            )
    except ValueError as exc:
        logger.warning("AI provider misconfigured: %s", exc)
        provider = None
    from cyberguardian.ai.redaction import Redactor
    from cyberguardian.ai.service import AIBudget

    return AIService(
        provider,
        budget=AIBudget(max_input_chars=ai.max_input_chars, daily_request_limit=ai.daily_request_limit),
        redactor=Redactor(redact_ips=ai.redact_ips),
    )


def create_app(settings: Settings | None = None, *, storage: Any = None) -> FastAPI:
    settings = settings or Settings()
    storage = storage or build_storage(settings)
    api_token = (
        settings.resolved_api_token() if storage.name != "memory" else getattr(storage, "api_token", "local-dev-token")
    )
    state = AppState(
        settings=settings,
        storage=storage,
        ai=build_ai_service(settings),
        api_token=api_token,
        scan_semaphore=asyncio.Semaphore(settings.max_concurrent_scans),
    )
    state.secret_box = SecretBox.from_data_dir(settings.data_dir)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await storage.initialize()
        await _load_runtime_settings(state)
        await PairingService(state).load_secrets()
        await _seed_demo_if_requested(state)
        logger.info(
            "CyberGuardian API %s ready (storage=%s, environment=%s)",
            __version__,
            storage.name,
            settings.environment,
        )
        try:
            yield
        finally:
            for task in list(state.tasks):
                task.cancel()
            await asyncio.gather(*state.tasks, return_exceptions=True)
            await storage.close()

    app = FastAPI(
        title="CyberGuardian API",
        version=__version__,
        description=(
            "AI cybersecurity for everyone: device audits, website analysis, repository checks and safe remediation."
        ),
        docs_url="/api/docs" if settings.environment == "standalone" else None,
        openapi_url="/api/openapi.json" if settings.environment == "standalone" else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.storage = storage
    app.state.ai = state.ai
    app.state.services_state = state
    app.state.api_token = api_token
    app.state.agent_secrets = state.agent_secrets
    app.state.secret_box = state.secret_box
    app.state.rate_limiter = RateLimiter(enabled=settings.ratelimit.enabled)
    app.state.spawn = state.spawn

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
            allow_credentials=False,
        )

    register_middleware(app)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [{"field": ".".join(str(p) for p in e.get("loc", [])), "message": e.get("msg")} for e in exc.errors()]
        return JSONResponse({"detail": "Invalid request", "errors": errors}, status_code=422)

    from cyberguardian_api.routers import register_routers

    register_routers(app, state)

    @app.get("/api/v1/health", tags=["system"])
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "storage": storage.name}

    return app


async def _load_runtime_settings(state: AppState) -> None:
    """Apply settings saved from the UI (AI provider keys are decrypted from the secret box)."""
    from cyberguardian.config import AISettings, RemediationSettings

    stored = await state.storage.kv_get("settings")
    if isinstance(stored, dict) and isinstance(stored.get("ai"), dict):
        ai = dict(stored["ai"])
        for provider in ("openai_compatible", "anthropic"):
            block = dict(ai.get(provider) or {})
            enc = block.get("api_key")
            if enc:
                block["api_key"] = state.secret_box.decrypt(enc)
            ai[provider] = block
        try:
            state.settings.ai = AISettings(**ai)
            state.ai = build_ai_service(state.settings)
        except Exception as exc:
            logger.warning("Stored AI settings invalid (%s); using environment configuration", exc)
    stored_r = await state.storage.kv_get("settings_remediation")
    if isinstance(stored_r, dict):
        try:
            state.settings.remediation = RemediationSettings(**stored_r)
        except Exception as exc:
            logger.warning("Stored remediation settings invalid (%s)", exc)


async def _seed_demo_if_requested(state: AppState) -> None:
    if not state.settings.demo_mode:
        return
    seeded = await state.storage.kv_get("demo_seeded")
    if seeded:
        return
    from cyberguardian_api.demo import seed_demo

    await seed_demo(state)
    await state.storage.kv_put("demo_seeded", True)
    logger.info("Demo workspace seeded (all records are labelled demo=true)")


__all__ = ["build_ai_service", "create_app"]
