"""Centralised, validated configuration loaded from environment variables (``CYBERGUARDIAN_``)."""

from __future__ import annotations

import json
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from cyberguardian.contracts.enums import AIProviderKind, RiskLevel


class OllamaSettings(BaseModel):
    base_url: str = "http://127.0.0.1:11434"
    model: str = "llama3.1"
    timeout: float = Field(default=90.0, gt=0, le=600)
    num_ctx: int = Field(default=8192, ge=1024, le=131072)


class OpenAICompatibleSettings(BaseModel):
    """OpenAI, Azure OpenAI (compatible), Groq, Mistral, DeepSeek, OpenRouter, vLLM, LM Studio…"""

    model_config = SettingsConfigDict(env_prefix="CYBERGUARDIAN_OPENAI_", extra="ignore")

    base_url: str = "https://api.openai.com/v1"
    api_key: SecretStr | None = None
    model: str = "gpt-4o-mini"
    timeout: float = Field(default=60.0, gt=0, le=600)


class AnthropicSettings(BaseModel):
    base_url: str = "https://api.anthropic.com"
    api_key: SecretStr | None = None
    model: str = "claude-sonnet-4-5"
    timeout: float = Field(default=60.0, gt=0, le=600)


class AISettings(BaseModel):
    default_provider: AIProviderKind = AIProviderKind.NONE
    max_input_chars: int = Field(default=60_000, ge=1000, le=400_000)
    daily_request_limit: int = Field(default=300, ge=1, le=10_000)
    redact_ips: bool = True
    ollama: OllamaSettings = Field(default_factory=OllamaSettings)
    openai_compatible: OpenAICompatibleSettings = Field(default_factory=OpenAICompatibleSettings)
    anthropic: AnthropicSettings = Field(default_factory=AnthropicSettings)


class StorageSettings(BaseModel):
    backend: Literal["json", "sqlite", "postgres"] = "json"
    path: Path | None = Field(default=None, description="SQLite database file (default: <data_dir>/cyberguardian.db)")
    url: SecretStr | None = Field(default=None, description="PostgreSQL DSN (postgres://user:pass@host/db)")


class WebsiteSettings(BaseModel):
    allowed_ports: Annotated[set[int], NoDecode] = Field(default_factory=lambda: {80, 443})
    request_interval: float = Field(default=0.5, ge=0.0, le=10.0)
    extended_enabled: bool = True

    @field_validator("allowed_ports", mode="before")
    @classmethod
    def _ports(cls, v: set[int] | list[int] | str) -> set[int]:
        # Environment variables arrive as text ("80,443"); accept JSON arrays as well.
        if isinstance(v, str) and v.strip().startswith("["):
            v = json.loads(v)
        if isinstance(v, str):
            parts = [p.strip() for p in v.replace(";", ",").split(",")]
            invalid = [p for p in parts if p and not p.isdigit()]
            if invalid:
                msg = f"invalid ports: {invalid}"
                raise ValueError(msg)
            v = {int(p) for p in parts if p}
        ports = {int(p) for p in v}
        bad = sorted(p for p in ports if not 1 <= p <= 65535)
        if bad:
            msg = f"invalid ports: {bad}"
            raise ValueError(msg)
        return ports


class GitHubSettings(BaseModel):
    token: SecretStr | None = None
    osv_enabled: bool = True


class RemediationSettings(BaseModel):
    enabled: bool = True
    max_risk: RiskLevel = RiskLevel.MEDIUM
    allow_reboot_requiring: bool = True


class AgentSettings(BaseModel):
    poll_interval: int = Field(default=15, ge=2, le=3600)
    pairing_ttl: int = Field(default=600, ge=60, le=86400)
    task_ttl: int = Field(default=3600, ge=60, le=86400 * 7)
    require_tls_off_loopback: bool = True


class RateLimitSettings(BaseModel):
    enabled: bool = True
    per_minute_default: int = Field(default=300, ge=1)
    per_minute_ai: int = Field(default=20, ge=1)
    per_minute_scans: int = Field(default=10, ge=1)


class Settings(BaseSettings):
    """Everything CyberGuardian needs, validated at startup."""

    model_config = SettingsConfigDict(
        env_prefix="CYBERGUARDIAN_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["standalone", "production"] = "standalone"
    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    data_dir: Path = Path("data")
    api_token: SecretStr | None = Field(
        default=None, description="Bearer token for the web UI/API; auto-generated when omitted."
    )
    cors_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)
    demo_mode: bool = Field(default=False, description="Seed a clearly labelled demo workspace on first start.")
    log_level: str = "INFO"
    log_json: bool = True
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=50 * 1024 * 1024)
    max_concurrent_scans: int = Field(default=3, ge=1, le=32)

    ai: AISettings = Field(default_factory=AISettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    website: WebsiteSettings = Field(default_factory=WebsiteSettings)
    github: GitHubSettings = Field(default_factory=GitHubSettings)
    remediation: RemediationSettings = Field(default_factory=RemediationSettings)
    agent: AgentSettings = Field(default_factory=AgentSettings)
    ratelimit: RateLimitSettings = Field(default_factory=RateLimitSettings)

    @field_validator("log_level")
    @classmethod
    def _level(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in allowed:
            msg = f"log_level must be one of {sorted(allowed)}"
            raise ValueError(msg)
        return v.upper()

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _origins(cls, v: list[str] | str) -> list[str]:
        if isinstance(v, str):
            v = json.loads(v) if v.strip().startswith("[") else [o.strip() for o in v.split(",") if o.strip()]
        return list(v)

    @model_validator(mode="after")
    def _production_guards(self) -> Settings:
        if self.environment == "production":
            if self.storage.backend == "json":
                msg = (
                    "production deployments must use the sqlite or postgres storage backend "
                    "(JSON files are single-process only)"
                )
                raise ValueError(msg)
            if self.host in ("0.0.0.0", "::") and self.api_token is None:  # noqa: S104 - guard against binding publicly without a token  # nosec B104 - reviewed
                msg = "binding to all interfaces in production requires CYBERGUARDIAN_API_TOKEN to be set"
                raise ValueError(msg)
            if "*" in self.cors_origins:
                msg = "wildcard CORS origins are not allowed in production"
                raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _ai_needs_key(self) -> Settings:
        if self.ai.default_provider is AIProviderKind.OPENAI_COMPATIBLE and self.ai.openai_compatible.api_key is None:
            msg = "CYBERGUARDIAN_OPENAI_API_KEY is required when the default AI provider is openai_compatible"
            raise ValueError(msg)
        if self.ai.default_provider is AIProviderKind.ANTHROPIC and self.ai.anthropic.api_key is None:
            msg = "CYBERGUARDIAN_ANTHROPIC_API_KEY is required when the default AI provider is anthropic"
            raise ValueError(msg)
        if self.storage.backend == "postgres" and self.storage.url is None:
            msg = "CYBERGUARDIAN_STORAGE_URL is required when the storage backend is postgres"
            raise ValueError(msg)
        return self

    # ---------------------------------------------------------------- helpers

    def resolved_api_token(self) -> str:
        """Return the configured token or load/create the one stored in the data directory."""
        if self.api_token is not None:
            return self.api_token.get_secret_value()
        return load_or_create_token(self.data_dir)

    def public_summary(self) -> dict[str, object]:
        """Configuration view that is safe to show in the UI (no secrets)."""
        return {
            "environment": self.environment,
            "host": self.host,
            "port": self.port,
            "data_dir": str(self.data_dir),
            "storage_backend": self.storage.backend,
            "demo_mode": self.demo_mode,
            "ai_default_provider": self.ai.default_provider.value,
            "ai_model": self.ai_model_name(),
            "ai_configured": self.ai.default_provider is not AIProviderKind.NONE,
            "ollama": {"base_url": self.ai.ollama.base_url, "model": self.ai.ollama.model},
            "openai_compatible": {
                "base_url": self.ai.openai_compatible.base_url,
                "model": self.ai.openai_compatible.model,
                "api_key_set": self.ai.openai_compatible.api_key is not None,
            },
            "anthropic": {
                "model": self.ai.anthropic.model,
                "api_key_set": self.ai.anthropic.api_key is not None,
            },
            "github_token_set": self.github.token is not None,
            "osv_enabled": self.github.osv_enabled,
            "website_allowed_ports": sorted(self.website.allowed_ports),
            "remediation_enabled": self.remediation.enabled,
            "remediation_max_risk": self.remediation.max_risk.value,
            "agent_poll_interval": self.agent.poll_interval,
        }

    def ai_model_name(self) -> str:
        return {
            AIProviderKind.OLLAMA: self.ai.ollama.model,
            AIProviderKind.OPENAI_COMPATIBLE: self.ai.openai_compatible.model,
            AIProviderKind.ANTHROPIC: self.ai.anthropic.model,
            AIProviderKind.NONE: "",
        }[self.ai.default_provider]


def load_or_create_token(data_dir: Path) -> str:
    """Load the API token from ``<data_dir>/api_token`` (mode 0600), creating it on first use."""
    path = data_dir / "api_token"
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    data_dir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    _write_secret_file(path, token)
    return token


def _write_secret_file(path: Path, value: str) -> None:
    import os

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    mode = 0o600
    fd = os.open(path, flags, mode)
    try:
        os.write(fd, value.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - Windows
        pass


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


__all__ = ["Settings", "get_settings", "load_or_create_token"]
