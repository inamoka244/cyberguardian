"""Report and AI assistant contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberguardian.contracts.enums import AIProviderKind, ReportFormat, Severity
from cyberguardian.contracts.findings import _require_utc, new_id, utcnow


class Report(BaseModel):
    """A generated security report. Content is stored per format."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(default_factory=lambda: new_id("rpt"))
    title: str = Field(min_length=1, max_length=200)
    subtitle: str = Field(default="", max_length=500)
    scan_ids: list[str] = Field(min_length=1)
    formats: list[ReportFormat] = Field(min_length=1)
    content: dict[str, str] = Field(default_factory=dict, description="format -> rendered document")
    generated_at: datetime = Field(default_factory=utcnow)
    ai_summary_included: bool = False
    ai_summary: str | None = Field(default=None, max_length=20000)
    created_by: str = Field(default="user", max_length=64)
    demo: bool = False

    _tz_generated = field_validator("generated_at")(_require_utc)

    def size_bytes(self) -> int:
        return sum(len(v.encode("utf-8")) for v in self.content.values())


# --------------------------------------------------------------------------
# AI assistant
# --------------------------------------------------------------------------


class AIProviderPublicInfo(BaseModel):
    """What the UI may know about a configured provider (never the API key)."""

    kind: AIProviderKind
    label: str = Field(min_length=1, max_length=120)
    model: str = Field(min_length=1, max_length=200)
    base_url: str | None = Field(default=None, max_length=500)
    api_key_set: bool = False
    is_default: bool = False
    supports_json_mode: bool = True
    notes: str = Field(default="", max_length=500)


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=32000)


class AIContext(BaseModel):
    """Evidence bundle handed to the model. Built by the backend, never by the browser."""

    scan_ids: list[str] = Field(default_factory=list, max_length=5)
    finding_ids: list[str] = Field(default_factory=list, max_length=200)
    include_history: bool = Field(default=False, description="Include recent scan comparisons.")
    budget: dict[str, Any] = Field(default_factory=dict, repr=False, exclude=True)


class AIAnswer(BaseModel):
    """Structured model output. Everything the model claims is validated against evidence."""

    answer: str = Field(min_length=1, max_length=12000)
    cited_finding_ids: list[str] = Field(default_factory=list, max_length=100)
    key_points: list[str] = Field(default_factory=list, max_length=12)
    disclaimers: list[str] = Field(default_factory=list, max_length=10)
    provider: AIProviderKind = AIProviderKind.NONE
    model: str = Field(default="", max_length=200)
    redactions: int = Field(default=0, ge=0, description="Number of sensitive fragments redacted before sending.")
    truncated: bool = Field(default=False, description="True when the context exceeded the budget and was cut.")
    refused: bool = Field(default=False, description="True when the request was refused by policy.")


class AIPrioritizedItem(BaseModel):
    finding_id: str = Field(min_length=1, max_length=128)
    priority_rank: int = Field(ge=1)
    rationale: str = Field(min_length=1, max_length=2000)
    effort: Literal["low", "medium", "high"] = "medium"
    risk_if_ignored: Literal["low", "medium", "high", "critical"] = "medium"


class AIPrioritization(BaseModel):
    items: list[AIPrioritizedItem] = Field(default_factory=list, max_length=100)
    summary: str = Field(default="", max_length=4000)
    provider: AIProviderKind = AIProviderKind.NONE
    model: str = Field(default="", max_length=200)
    dropped_unknown_ids: list[str] = Field(default_factory=list)
    redactions: int = 0


class AIConnectionStatus(BaseModel):
    ok: bool
    provider: AIProviderKind
    model: str = Field(default="", max_length=200)
    latency_ms: int | None = Field(default=None, ge=0)
    detail: str = Field(default="", max_length=2000)
    checked_at: datetime = Field(default_factory=utcnow)

    _tz_checked = field_validator("checked_at")(_require_utc)


class Conversation(BaseModel):
    """A persisted assistant conversation (stored locally)."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(default_factory=lambda: new_id("cnv"))
    title: str = Field(default="New conversation", max_length=200)
    messages: list[ChatMessage] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    last_provider: AIProviderKind | None = None

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_updated = field_validator("updated_at")(_require_utc)


def severity_rank(severity: Severity) -> int:
    order = {
        Severity.CRITICAL: 5,
        Severity.HIGH: 4,
        Severity.MEDIUM: 3,
        Severity.LOW: 2,
        Severity.INFORMATIONAL: 1,
    }
    return order[severity]


__all__ = [
    "AIAnswer",
    "AIConnectionStatus",
    "AIContext",
    "AIPrioritization",
    "AIPrioritizedItem",
    "AIProviderKind",
    "AIProviderPublicInfo",
    "ChatMessage",
    "Conversation",
    "Report",
    "ReportFormat",
    "severity_rank",
]
