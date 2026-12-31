"""Agent ↔ server protocol contracts.

The agent always initiates communication (outbound only). After pairing, every
request is authenticated with a bearer token *and* signed with HMAC-SHA256 over
the device id, timestamp, nonce, method, path and body hash. The server rejects
stale timestamps and replayed nonces.

Message wire format is JSON. See ``docs/agent-protocol.md`` for the full
description.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberguardian.contracts.enums import AgentTaskKind, AgentTaskStatus
from cyberguardian.contracts.findings import _require_utc, utcnow

#: Protocol version shared by the agent and the API. Bump on incompatible changes.
AGENT_PROTOCOL_VERSION = 1

#: Accepted clock skew (seconds) for signed agent requests.
MAX_SKEW_SECONDS = 120

#: How long the server remembers nonces to prevent replay.
NONCE_TTL_SECONDS = 600

#: Default agent polling interval (seconds).
DEFAULT_POLL_INTERVAL = 15

#: Pairing challenges expire after this many seconds.
PAIRING_TTL_SECONDS = 600

#: Undelivered tasks expire after this many seconds.
TASK_TTL_SECONDS = 3600


class DeviceInfo(BaseModel):
    """Descriptive metadata about the Windows device an agent runs on."""

    model_config = ConfigDict(extra="ignore")

    hostname: str = Field(min_length=1, max_length=253)
    os_name: str = Field(default="unknown", max_length=120)
    os_version: str = Field(default="unknown", max_length=64)
    os_build: str = Field(default="unknown", max_length=32)
    os_arch: str = Field(default="unknown", max_length=32)
    manufacturer: str = Field(default="", max_length=120)
    model: str = Field(default="", max_length=120)
    domain_joined: bool = False
    is_admin: bool = Field(default=False, description="Whether the agent process runs elevated.")


class PairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pairing_id: str = Field(min_length=8, max_length=128)
    pairing_code: str = Field(min_length=4, max_length=64)
    agent_version: str = Field(min_length=1, max_length=32)
    protocol_version: int = Field(default=AGENT_PROTOCOL_VERSION, ge=1)
    device: DeviceInfo


class PairResponse(BaseModel):
    device_id: str
    agent_token: str
    hmac_secret: str
    server_version: str
    poll_interval_seconds: int = DEFAULT_POLL_INTERVAL
    remediation_enabled: bool = Field(
        default=False, description="Server-side opt-in; the agent also keeps a local opt-in flag."
    )


class Heartbeat(BaseModel):
    agent_version: str = Field(min_length=1, max_length=32)
    is_admin: bool = False
    remediation_enabled: bool = False
    hostname: str | None = Field(default=None, max_length=253)


class AgentTask(BaseModel):
    """A unit of work assigned by the server to a specific device."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(default_factory=lambda: f"task_{uuid4().hex}", min_length=1, max_length=128)
    device_id: str = Field(min_length=1, max_length=128)
    kind: AgentTaskKind
    payload: dict[str, Any] = Field(default_factory=dict)
    status: AgentTaskStatus = AgentTaskStatus.PENDING
    created_at: datetime = Field(default_factory=utcnow)
    delivered_at: datetime | None = None
    completed_at: datetime | None = None
    expires_at: datetime
    result: dict[str, Any] | None = None
    error: str | None = Field(default=None, max_length=2000)

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_delivered = field_validator("delivered_at")(_require_utc)
    _tz_completed = field_validator("completed_at")(_require_utc)
    _tz_expires = field_validator("expires_at")(_require_utc)


class TaskResult(BaseModel):
    """Posted by the agent when a task finishes."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1, max_length=128)
    status: str = Field(pattern=r"^(completed|failed|unsupported)$")
    error: str | None = Field(default=None, max_length=2000)
    data: dict[str, Any] = Field(default_factory=dict)
    agent_version: str = Field(min_length=1, max_length=32)
    is_admin: bool = False
    duration_ms: int | None = Field(default=None, ge=0, le=3_600_000)
    finished_at: datetime = Field(default_factory=utcnow)

    _tz_finished = field_validator("finished_at")(_require_utc)


class RemediationOutcome(BaseModel):
    """Result of executing an allow-listed remediation action on the device."""

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(min_length=1, max_length=128)
    outcome: str = Field(pattern=r"^(applied|failed|precondition_failed|unsupported|rejected_by_policy)$")
    before: dict[str, Any] = Field(default_factory=dict)
    after: dict[str, Any] = Field(default_factory=dict)
    verification_status: str = Field(pattern=r"^(pass|fail|unknown|error|not_supported)$")
    output: str = Field(default="", max_length=8000, description="Sanitised tail of the command output.")
    rollback_snapshot: dict[str, Any] = Field(default_factory=dict)
    reboot_required: bool = False


class Device(BaseModel):
    """A paired device as known by the server."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=253)
    hostname: str = Field(min_length=1, max_length=253)
    info: DeviceInfo
    agent_version: str = Field(min_length=1, max_length=32)
    paired_at: datetime = Field(default_factory=utcnow)
    last_seen: datetime | None = None
    is_admin: bool = False
    remediation_enabled: bool = Field(
        default=False,
        description="User opt-in to allow policy-controlled remediation on this device.",
    )
    # Stored (needed to authenticate the agent) but never serialised by the API, which
    # returns a public projection instead of the Device model itself.
    token_hash: str = Field(repr=False, max_length=128)
    encrypted_secrets: str | None = Field(
        default=None,
        repr=False,
        max_length=2048,
        description="Fernet token holding the agent token and HMAC secret.",
    )

    def public(self) -> dict[str, Any]:
        """API-safe view of the device."""
        return self.model_dump(mode="json", exclude={"token_hash", "encrypted_secrets"})

    revoked: bool = False
    demo: bool = False

    _tz_paired = field_validator("paired_at")(_require_utc)
    _tz_seen = field_validator("last_seen")(_require_utc)


class PairingChallenge(BaseModel):
    """A short-lived, single-use pairing challenge created from the web UI."""

    id: str = Field(min_length=8, max_length=128)
    code_hash: str = Field(min_length=64, max_length=128, description="SHA-256 of the normalised code.")
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    consumed_at: datetime | None = None
    device_id: str | None = None
    label: str = Field(default="", max_length=120, description="Optional note shown in the UI (not secret).")

    _tz_created = field_validator("created_at")(_require_utc)
    _tz_expires = field_validator("expires_at")(_require_utc)
    _tz_consumed = field_validator("consumed_at")(_require_utc)

    @property
    def consumed(self) -> bool:
        return self.consumed_at is not None or self.device_id is not None


__all__ = [
    "AGENT_PROTOCOL_VERSION",
    "DEFAULT_POLL_INTERVAL",
    "MAX_SKEW_SECONDS",
    "NONCE_TTL_SECONDS",
    "PAIRING_TTL_SECONDS",
    "TASK_TTL_SECONDS",
    "AgentTask",
    "AgentTaskKind",
    "AgentTaskStatus",
    "Device",
    "DeviceInfo",
    "Heartbeat",
    "PairRequest",
    "PairResponse",
    "PairingChallenge",
    "RemediationOutcome",
    "TaskResult",
]
