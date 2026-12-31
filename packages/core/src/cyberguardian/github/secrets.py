"""Local secret detection (gitleaks-style rules).

Detection runs on the machine that performs the audit. Only the rule id, file path,
line number and a short, non-reversible preview are ever reported.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass

from cyberguardian.contracts.enums import Confidence


@dataclass(frozen=True)
class SecretMatch:
    rule_id: str
    description: str
    path: str
    line: int
    preview: str
    confidence: Confidence


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def _high_entropy(prefix: str, body: str) -> bool:
    return _entropy(body) >= 3.0


PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]|example|sample|placeholder|changeme|change_me|dummy|xxx+|<[^>]+>|\$\{|\{\{|insert[_-]|replace[_-]|todo)"
)


class Rule:
    def __init__(
        self,
        rule_id: str,
        description: str,
        pattern: str,
        confidence: Confidence,
        *,
        validator: Callable[[re.Match[str]], bool] | None = None,
    ) -> None:
        self.id = rule_id
        self.description = description
        self.re = re.compile(pattern)
        self.confidence = confidence
        self.validator = validator


def _aws_ok(m: re.Match[str]) -> bool:
    return _high_entropy("", m.group(0)[4:])


RULES: list[Rule] = [
    Rule(
        "aws-access-key",
        "AWS access key ID",
        r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})\b",
        Confidence.HIGH,
        validator=_aws_ok,
    ),
    Rule(
        "github-pat",
        "GitHub personal access token",
        r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b",
        Confidence.HIGH,
    ),
    Rule(
        "github-fine-grained-pat",
        "GitHub fine-grained personal access token",
        r"\b(github_pat_[A-Za-z0-9_]{22,255})\b",
        Confidence.HIGH,
    ),
    Rule("slack-token", "Slack token", r"\b(xox[baprs]-[A-Za-z0-9-]{10,250})\b", Confidence.HIGH),
    Rule("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", Confidence.HIGH),
    Rule(
        "stripe-key",
        "Stripe secret/live key",
        r"\b([sr]k_live_[0-9a-zA-Z]{24,99})\b",
        Confidence.HIGH,
    ),
    Rule(
        "private-key",
        "Private key block",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
        Confidence.HIGH,
    ),
    Rule(
        "openai-key",
        "OpenAI API key",
        r"\b(sk-[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b",
        Confidence.HIGH,
    ),
    Rule(
        "anthropic-key",
        "Anthropic API key",
        r"\b(sk-ant-[A-Za-z0-9_\-]{40,120})\b",
        Confidence.HIGH,
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
        Confidence.MEDIUM,
    ),
    Rule(
        "generic-api-secret",
        "Hard-coded secret assigned to a credential-like variable",
        r"(?i)\b(api[_\-]?key|secret|client[_\-]?secret|password|passwd|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\b\s*[:=]\s*[\"']([^\"'\s]{8,120})[\"']",
        Confidence.MEDIUM,
        validator=lambda m: (
            not PLACEHOLDER_RE.search(m.group(2)) and m.group(2).lower() not in {"password", "changeme"}
        ),
    ),
]

SKIP_SUFFIXES = (
    ".lock",
    ".min.js",
    ".min.css",
    ".map",
    ".svg",
    ".png",
    ".jpg",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".pdf",
    ".snap",
)
SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "poetry.lock",
    "uv.lock",
}
SKIP_SUFFIX_NAMES = (".example", ".sample", ".template", ".dist")


def _preview(secret: str) -> str:
    return secret[:4] + "…" + secret[-2:] if len(secret) > 12 else "***"


def scan_for_secrets(files: list[tuple[str, str | None]]) -> list[SecretMatch]:
    matches: list[SecretMatch] = []
    for path, text in files:
        if text is None or path in SKIP_NAMES or path.endswith(SKIP_SUFFIXES) or path.endswith(SKIP_SUFFIX_NAMES):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 10_000:
                continue
            for rule in RULES:
                for m in rule.re.finditer(line):
                    secret = m.group(1) if m.groups() else m.group(0)
                    if rule.validator is not None and not rule.validator(m):
                        continue
                    matches.append(
                        SecretMatch(
                            rule.id,
                            rule.description,
                            path,
                            lineno,
                            _preview(secret),
                            rule.confidence,
                        )
                    )
                    break
    return matches


__all__ = ["RULES", "SecretMatch", "scan_for_secrets"]
