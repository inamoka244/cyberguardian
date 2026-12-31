"""Remediation policy engine.

The policy is the *only* gate between "a user clicked approve" and "an agent runs a
command". It is deterministic, versioned and has no AI involvement.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cyberguardian.contracts.agent import Device
from cyberguardian.contracts.enums import FindingStatus, RiskLevel
from cyberguardian.contracts.findings import Finding
from cyberguardian.contracts.remediation import (
    APPROVAL_TTL_SECONDS,
    DEFAULT_MAX_RISK,
    POLICY_VERSION,
    RISK_ORDER,
    ChangePreview,
    PolicyDecision,
    RemediationPreview,
)
from cyberguardian.remediation.actions import ACTIONS, get_action

#: Actions that would weaken a security control. They are deliberately absent from the
#: allow-list; this set exists so tests can assert that they never appear and so the
#: policy can refuse them by name even if a registry were ever extended by mistake.
DENIED_ACTION_IDS: frozenset[str] = frozenset(
    {
        "win.disable_defender",
        "win.disable_defender_realtime",
        "win.disable_firewall",
        "win.disable_firewall_profiles",
        "win.disable_uac",
        "win.disable_rdp_nla",
        "win.enable_smb1",
        "win.enable_autologon",
        "win.disable_tamper_protection",
        "win.disable_updates",
        "win.disable_secure_boot",
        "win.decrypt_bitlocker",
        "win.enable_guest",
        "win.add_exclusion",
        "win.run_command",
        "win.exec",
    }
)


@dataclass(frozen=True)
class PolicyConfig:
    enabled: bool = True
    max_risk: RiskLevel = DEFAULT_MAX_RISK
    allow_reboot_requiring: bool = True
    require_device_opt_in: bool = True
    require_admin_agent: bool = True


def _is_denied_by_name(action_id: str) -> bool:
    return action_id in DENIED_ACTION_IDS


def evaluate_action(
    action_id: str,
    *,
    device: Device | None,
    finding: Finding | None,
    snapshot: dict[str, Any] | None,
    config: PolicyConfig | None = None,
) -> PolicyDecision:
    """Decide whether *action_id* may be offered for *device* / *finding*."""
    config = config or PolicyConfig()
    reasons: list[str] = []

    def deny(reason: str) -> PolicyDecision:
        return PolicyDecision(allowed=False, reasons=[*reasons, reason], policy_version=POLICY_VERSION)

    if not config.enabled:
        return deny("Automated remediation is disabled on this server.")
    if _is_denied_by_name(action_id):
        return deny("Actions that weaken security controls are never allowed.")
    spec = get_action(action_id)
    if spec is None:
        return deny(f"'{action_id}' is not in the allow-list of remediation actions.")
    if device is None:
        return deny("A paired device is required.")
    if device.revoked:
        return deny("This device has been revoked.")
    if config.require_device_opt_in and not device.remediation_enabled:
        return deny("Automated remediation is not enabled for this device. Enable it on the device page first.")
    if RISK_ORDER[spec.meta.risk] > RISK_ORDER[config.max_risk]:
        return deny(f"Risk level '{spec.meta.risk.value}' exceeds the configured maximum '{config.max_risk.value}'.")
    if spec.meta.requires_reboot and not config.allow_reboot_requiring:
        return deny("Actions that require a restart are disabled by policy.")
    if config.require_admin_agent and "administrator" in spec.meta.required_permissions and not device.is_admin:
        return deny(
            "The agent on this device is not running as administrator; restart it elevated to apply this action."
        )
    if finding is not None:
        if finding.status in (FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE):
            return deny(f"The finding is already marked '{finding.status.value}'.")
        if finding.check_id not in spec.meta.related_check_ids and finding.check_id != spec.meta.verification_check_id:
            return deny("The finding was not produced by a check this action addresses.")
    if snapshot is not None:
        try:
            already = spec.desired_state_reached(snapshot)
        except Exception:
            return deny("The current-state snapshot could not be interpreted.")
        if already:
            return deny("The device is already in the desired state; there is nothing to change.")
    return PolicyDecision(allowed=True, reasons=reasons, policy_version=POLICY_VERSION)


def build_preview(
    action_id: str,
    *,
    device_id: str,
    finding_id: str | None,
    decision: PolicyDecision,
    snapshot: dict[str, Any] | None,
    now: datetime | None = None,
) -> RemediationPreview:
    """Build a preview bound to an exact action + device + finding + snapshot."""
    spec = get_action(action_id)
    if spec is None:
        msg = "unknown action"
        raise ValueError(msg)
    now = now or datetime.now(UTC)
    expires = now + timedelta(seconds=APPROVAL_TTL_SECONDS)
    changes: list[ChangePreview] = []
    if decision.allowed and snapshot is not None:
        changes = spec.changes(snapshot)
    preview_hash = compute_preview_hash(action_id, device_id, finding_id, snapshot, expires)
    return RemediationPreview(
        action_id=action_id,
        device_id=device_id,
        finding_id=finding_id,
        action=spec.meta,
        decision=decision,
        changes=changes,
        risk=spec.meta.risk,
        requires_admin="administrator" in spec.meta.required_permissions,
        rollback_available=spec.meta.rollback_available,
        verification_check_id=spec.meta.verification_check_id,
        requires_reboot=spec.meta.requires_reboot,
        current_state=snapshot or {},
        preview_hash=preview_hash,
        expires_at=expires,
        created_at=now,
    )


def compute_preview_hash(
    action_id: str,
    device_id: str,
    finding_id: str | None,
    snapshot: dict[str, Any] | None,
    expires: datetime,
) -> str:
    material = json.dumps(
        {
            "policy": POLICY_VERSION,
            "action": action_id,
            "device": device_id,
            "finding": finding_id,
            "snapshot": snapshot or {},
            "expires": expires.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode()).hexdigest()


def validate_approval_binding(
    *,
    approval_hash: str,
    expected_hash: str,
    action_id: str,
    expected_action_id: str,
    device_id: str,
    expected_device_id: str,
    expires_at: datetime,
    used: bool,
    now: datetime | None = None,
) -> str | None:
    """Return a refusal reason if an approval cannot be used for a job, else None."""
    now = now or datetime.now(UTC)
    if used:
        return "This approval has already been used."
    if expires_at.tzinfo is None or now > expires_at:
        return "This approval has expired. Preview the action again and re-approve."
    if not _consteq(approval_hash, expected_hash):
        return "The approval does not match this preview."
    if action_id != expected_action_id or device_id != expected_device_id:
        return "The approval was issued for a different action or device."
    return None


def _consteq(a: str, b: str) -> bool:
    return hashlib.sha256(a.encode()).digest() == hashlib.sha256(b.encode()).digest()


def snapshot_from_scan_results(action_id: str, results: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Derive the latest snapshot for *action_id* from a device scan's serialised results."""
    spec = get_action(action_id)
    if spec is None:
        return None
    for r in results:
        if r.get("check_id") == spec.meta.verification_check_id:
            ev = r.get("evidence") or {}
            raw = ev.get("_snapshot")
            if isinstance(raw, dict):
                return raw
            # Fall back to reconstructing from evidence shapes the evaluator emits.
            if "profiles" in ev:
                return {"profiles": [{"name": k, "enabled": v} for k, v in ev["profiles"].items()]}
            if "enable_lua" in ev:
                return {"enable_lua": ev["enable_lua"]}
            if "network_level_auth" in ev:
                return {"user_authentication": 1 if ev["network_level_auth"] else 0}
            if "smb1_enabled" in ev:
                return {"smb1_enabled": ev["smb1_enabled"]}
            if "real_time_protection_enabled" in ev:
                return {"real_time_protection_enabled": ev["real_time_protection_enabled"]}
    return None


__all__ = [
    "ACTIONS",
    "DENIED_ACTION_IDS",
    "PolicyConfig",
    "build_preview",
    "compute_preview_hash",
    "evaluate_action",
    "snapshot_from_scan_results",
    "validate_approval_binding",
]
