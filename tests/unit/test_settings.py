"""Settings validation tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from cyberguardian.config import Settings, load_or_create_token
from cyberguardian.contracts.enums import AIProviderKind, RiskLevel


def test_defaults_are_secure():
    s = Settings()
    assert s.host == "127.0.0.1" and s.port == 8787
    assert s.storage.backend == "json" and s.environment == "standalone"
    assert s.ai.default_provider is AIProviderKind.NONE
    assert s.website.allowed_ports == {80, 443}
    assert s.remediation.max_risk is RiskLevel.MEDIUM
    assert s.demo_mode is False


def test_production_guards():
    with pytest.raises(ValueError, match="sqlite or postgres"):
        Settings(environment="production")
    with pytest.raises(ValueError, match="API_TOKEN"):
        Settings(environment="production", host="0.0.0.0", storage={"backend": "sqlite"})
    with pytest.raises(ValueError, match="wildcard"):
        Settings(
            environment="production",
            storage={"backend": "sqlite"},
            api_token="x" * 40,
            cors_origins=["*"],
        )
    ok = Settings(
        environment="production",
        host="0.0.0.0",
        storage={"backend": "sqlite"},
        api_token="x" * 40,
        cors_origins=["https://panel.example"],
    )
    assert ok.environment == "production"


def test_ai_provider_requires_key():
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        Settings(ai={"default_provider": "openai_compatible"})
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        Settings(ai={"default_provider": "anthropic"})
    assert (
        Settings(
            ai={"default_provider": "openai_compatible", "openai_compatible": {"api_key": "k"}}
        ).ai.openai_compatible.api_key
        is not None
    )
    assert Settings(ai={"default_provider": "ollama"}).ai.ollama.model


def test_postgres_requires_url():
    with pytest.raises(ValueError, match="STORAGE_URL"):
        Settings(storage={"backend": "postgres"})
    assert Settings(storage={"backend": "postgres", "url": "postgres://u:p@h/db"}).storage.url is not None


def test_invalid_ports_and_log_level_rejected():
    with pytest.raises(ValueError, match="invalid ports"):
        Settings(website={"allowed_ports": {80, 99999}})
    with pytest.raises(ValueError, match="log_level"):
        Settings(log_level="LOUD")


def test_public_summary_never_contains_secrets():
    s = Settings(
        ai={
            "default_provider": "openai_compatible",
            "openai_compatible": {"api_key": "sk-secret-value"},
        },
        github={"token": "ghp_secret"},
        api_token="t" * 40,
    )
    summary = str(s.public_summary())
    assert "sk-secret-value" not in summary and "ghp_secret" not in summary and "t" * 40 not in summary
    assert s.public_summary()["ai_configured"] is True


def test_token_is_created_once_with_restrictive_permissions(tmp_path: Path):
    t1 = load_or_create_token(tmp_path)
    t2 = load_or_create_token(tmp_path)
    assert t1 == t2 and len(t1) >= 40
    assert ((tmp_path / "api_token").stat().st_mode & 0o777) == 0o600
    (tmp_path / "api_token").write_text("short")
    assert load_or_create_token(tmp_path) != "short"


def test_allowed_ports_accept_comma_separated_env_value(monkeypatch):
    from cyberguardian.config import Settings

    monkeypatch.setenv("CYBERGUARDIAN_WEBSITE__ALLOWED_PORTS", "80, 443 ,8443")
    assert Settings().website.allowed_ports == {80, 443, 8443}
    monkeypatch.setenv("CYBERGUARDIAN_WEBSITE__ALLOWED_PORTS", "[8080]")
    assert Settings().website.allowed_ports == {8080}
    monkeypatch.setenv("CYBERGUARDIAN_WEBSITE__ALLOWED_PORTS", "80,nope")
    with pytest.raises(ValueError, match="invalid ports"):
        Settings()
