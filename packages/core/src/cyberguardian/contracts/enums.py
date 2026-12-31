"""Shared enumerations for CyberGuardian.

These values are part of the public contract between the backend, the Windows
agent and the web frontend. Changing a *value* is a breaking change.
"""

from enum import StrEnum


class Severity(StrEnum):
    """How much risk a finding represents if it is real."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(StrEnum):
    """How certain the scanner is that the finding is real.

    Severity and confidence are intentionally independent: a scanner can be
    *certain* about a *low-severity* observation, or *unsure* about a potentially
    high-severity one.
    """

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CheckStatus(StrEnum):
    """Outcome of a single check.

    Only ``PASS``, ``FAIL`` and ``WARNING`` are security verdicts. The other
    values mean the check could *not* reach a verdict and must never be
    reported as a vulnerability.
    """

    PASS = "pass"  # noqa: S105 - enum literal, not a credential  # nosec B105 - reviewed
    FAIL = "fail"
    WARNING = "warning"
    UNKNOWN = "unknown"
    NOT_SUPPORTED = "not_supported"
    ERROR = "error"


#: Statuses that count as "the check produced a verdict".
VERDICT_STATUSES: frozenset[CheckStatus] = frozenset({CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.WARNING})
#: Statuses that mean the check could not be evaluated (counted against coverage).
INCONCLUSIVE_STATUSES: frozenset[CheckStatus] = frozenset(
    {CheckStatus.UNKNOWN, CheckStatus.NOT_SUPPORTED, CheckStatus.ERROR}
)


class ScanType(StrEnum):
    WEBSITE = "website"
    GITHUB = "github"
    DEVICE = "device"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_FOR_AGENT = "waiting_for_agent"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_SCAN_STATUSES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}
)


class AssetType(StrEnum):
    WEBSITE = "website"
    GITHUB_REPOSITORY = "github_repository"
    DEVICE = "device"


class FindingStatus(StrEnum):
    OPEN = "open"
    ACCEPTED_RISK = "accepted_risk"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class RiskLevel(StrEnum):
    """Risk classification of a remediation action (independent of finding severity)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AgentTaskKind(StrEnum):
    SCAN = "scan"
    REMEDIATE = "remediate"
    ROLLBACK = "rollback"


class AgentTaskStatus(StrEnum):
    PENDING = "pending"
    DELIVERED = "delivered"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"


class RemediationJobStatus(StrEnum):
    AWAITING_AGENT = "awaiting_agent"
    RUNNING = "running"
    VERIFYING = "verifying"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    VERIFICATION_FAILED = "verification_failed"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"
    EXPIRED = "expired"


class DeviceStatus(StrEnum):
    NEVER_CONNECTED = "never_connected"
    ONLINE = "online"
    OFFLINE = "offline"


class ReportFormat(StrEnum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


class AIProviderKind(StrEnum):
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"
    ANTHROPIC = "anthropic"
    NONE = "none"


class AISeverity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
