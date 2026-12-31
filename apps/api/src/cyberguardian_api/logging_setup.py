"""Structured JSON logging with secret redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from typing import Any

REDACT_RE = re.compile(r"(?i)(authorization|api[_\-]?key|token|secret|password)([\"'\s:=]+)([^\s,}\"']+)")
BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/=]{8,}")
KEY_LIKE_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"
)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        cleaned = REDACT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", msg)
        cleaned = BEARER_RE.sub("Bearer [REDACTED]", cleaned)
        cleaned = KEY_LIKE_RE.sub("[REDACTED]", cleaned)
        record.msg = cleaned
        record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in (
            "method",
            "path",
            "status",
            "duration_ms",
            "request_id",
            "scan_id",
            "job_id",
            "device_id",
        ):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)[:4000]
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO", *, as_json: bool = True) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    for h in handlers:
        h.setFormatter(
            JsonFormatter() if as_json else logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        h.addFilter(RedactingFilter())
    logging.basicConfig(level=level, handlers=handlers, force=True)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


__all__ = ["JsonFormatter", "RedactingFilter", "configure_logging"]
