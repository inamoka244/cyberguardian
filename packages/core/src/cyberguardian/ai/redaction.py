"""Sensitive-data redaction applied before any text leaves the machine for an AI provider."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    ("stripe_key", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{24,}\b"), "[REDACTED_STRIPE_KEY]"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "basic_auth_header",
        re.compile(r"(?i)\bAuthorization:\s*Basic\s+[A-Za-z0-9+/=]{8,}"),
        "Authorization: Basic [REDACTED]",
    ),
    (
        "assigned_secret",
        re.compile(
            r"""(?i)\b(api[_\-]?key|secret|client[_\-]?secret|password|passwd|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9/+_\-\.=]{8,})["']?"""
        ),
        r"\1=[REDACTED]",
    ),
    (
        "connection_string_password",
        re.compile(r"(?i)([a-z][a-z0-9+.\-]*://[^:/\s]+:)([^@\s]{3,})@"),
        r"\1[REDACTED]@",
    ),
    (
        "windows_user_path",
        re.compile(
            r"(?i)([A-Z]:\\Users\\)([^\\\s\"']+)",
        ),
        r"\1[USER]",
    ),
    ("unix_home_path", re.compile(r"(/home/)([^/\s\"']+)") if False else re.compile(r"(/home/)([^/\s\"']+)") , r"\1[USER]"),
    (
        "email_address",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
]


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


class Redactor:
    """Removes credentials and personal identifiers from text sent to AI providers."""

    def __init__(self, *, redact_ips: bool = True, extra_terms: list[str] | None = None) -> None:
        self.redact_ips = redact_ips
        self.extra_terms = [t for t in (extra_terms or []) if t and len(t) >= 4]

    def redact(self, text: str) -> RedactionResult:
        counts: dict[str, int] = {}
        for name, pattern, replacement in RULES:

            def _sub(m: re.Match[str], _r: str = replacement, _n: str = name) -> str:
                counts[_n] = counts.get(_n, 0) + 1
                return _r

            text = pattern.sub(_sub, text)
        if self.redact_ips:

            def _ip(m: re.Match[str]) -> str:
                counts["ip_address"] = counts.get("ip_address", 0) + 1
                return "[REDACTED_IP]"

            text = re.sub(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", _ip, text)
            text = re.sub(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", _ip, text, flags=re.I)
        for term in self.extra_terms:
            if term and term in text:
                counts["configured_term"] = counts.get("configured_term", 0) + text.count(term)
                text = text.replace(term, "[REDACTED]")
        return RedactionResult(text=text, counts=counts)


__all__ = ["RULES", "RedactionResult", "Redactor"]
