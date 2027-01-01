"""Remediation policy tests: unsafe remediation must be impossible to request."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from cyberguardian.contracts import (
    CheckStatus,
    Finding,
    FindingStatus,
    RiskLevel,
    Severity,
)
from cyberguardian.contracts.agent import Device, DeviceInfo
from cyberguardian.remediation import (
    ACTIONS,
    DENIED_ACTION_IDS,
    PolicyConfig,
    build_preview,
    evaluate_action,
    get_action,
    public_catalog,
    validate_approval_binding,
    validate_snapshot,
)
from cyberguardian.remediation.actions import SnapshotError

NOW = datetime(2026, 12, 31, tzinfo=UTC)


def device(**kw) -> Device:
    base = {
        "id": "dev_1",
        "name": "PC",
        "hostname": "PC",
        "info": DeviceInfo(hostname="PC"),
        "agent_version": "0.1.0",
        "token_hash": "x" * 64,
        "is_admin": True,
        "remediation_enabled": True,
    }
    base.update(kw)
    return Device(**base)


def finding(check_id: str = "win.firewall.enabled", status: FindingStatus = FindingStatus.OPEN) -> Finding:
    return Finding(
        asset_id="dev_1",
        asset_label="PC",
        asset_type="device",
        scanner="windows",
        scan_id="scn_1",
        check_id=check_id,
        title="t",
        description="d",
        severity=Severity.HIGH,
        confidence="high",
        status=status,
    )  # type: ignore[arg-type]


# ------------------------------------------------------------------- registry


def test_registry_contains_only_hardening_actions():
    assert set(ACTIONS) == {
        "win.enable_firewall_profiles",
        "win.enable_uac",
        "win.enable_rdp_nla",
        "win.disable_smb1",
        "win.enable_defender_realtime",
    }
    assert not (set(ACTIONS) & DENIED_ACTION_IDS)
    for spec in ACTIONS.values():
        assert spec.meta.rollback_available is True
        assert spec.snapshot_ps and spec.apply_ps and spec.verify_ps
        # No snippet may contain a destructive or control-weakening verb as a command.
        for snippet in (spec.apply_ps, spec.verify_ps, spec.snapshot_ps):
            assert "Remove-" not in snippet and "Uninstall-" not in snippet
            assert "DisableRealtimeMonitoring $true" not in snippet
            assert "EnableLUA -Value 0" not in snippet


def test_public_catalog_matches_registry():
    assert {a.id for a in public_catalog()} == set(ACTIONS)


@pytest.mark.parametrize("action_id", sorted(DENIED_ACTION_IDS))
def test_weakening_actions_are_refused_by_name(action_id: str):
    d = evaluate_action(action_id, device=device(), finding=None, snapshot=None)
    assert not d.allowed
    assert "never allowed" in d.reasons[0]


def test_unknown_action_is_refused():
    d = evaluate_action("win.run_powershell", device=device(), finding=None, snapshot=None)
    assert not d.allowed and "allow-list" in d.reasons[0]


# -------------------------------------------------------------------- policy


def test_allowed_when_every_precondition_holds():
    snap = {
        "profiles": [
            {"name": "Domain", "enabled": False},
            {"name": "Private", "enabled": True},
            {"name": "Public", "enabled": False},
        ]
    }
    d = evaluate_action("win.enable_firewall_profiles", device=device(), finding=finding(), snapshot=snap)
    assert d.allowed and d.policy_version == "1.0"


def test_requires_device():
    d = evaluate_action("win.enable_firewall_profiles", device=None, finding=finding(), snapshot=None)
    assert not d.allowed and "paired device" in d.reasons[0]


def test_requires_device_opt_in():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(remediation_enabled=False),
        finding=finding(),
        snapshot=None,
    )
    assert not d.allowed and "not enabled for this device" in d.reasons[0]


def test_revoked_device_is_refused():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(revoked=True),
        finding=finding(),
        snapshot=None,
    )
    assert not d.allowed


def test_requires_admin_agent_for_admin_actions():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(is_admin=False),
        finding=finding(),
        snapshot=None,
    )
    assert not d.allowed and "administrator" in d.reasons[0]


def test_risk_ceiling_blocks_medium_risk_by_default_only_when_configured_lower():
    snap = {"smb1_enabled": True}
    assert (
        evaluate_action(
            "win.disable_smb1",
            device=device(),
            finding=finding("win.smb.v1_disabled"),
            snapshot=snap,
            config=PolicyConfig(max_risk=RiskLevel.LOW),
        ).allowed
        is False
    )
    assert (
        evaluate_action(
            "win.disable_smb1",
            device=device(),
            finding=finding("win.smb.v1_disabled"),
            snapshot=snap,
        ).allowed
        is True
    )


def test_reboot_requiring_actions_can_be_disabled():
    snap = {"enable_lua": 0}
    d = evaluate_action(
        "win.enable_uac",
        device=device(),
        finding=finding("win.uac.enabled"),
        snapshot=snap,
        config=PolicyConfig(allow_reboot_requiring=False),
    )
    assert not d.allowed and "restart" in d.reasons[0]


def test_finding_must_match_action_and_be_open():
    snap = {"profiles": [{"name": "Public", "enabled": False}]}
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(),
        finding=finding("win.bitlocker.os_volume"),
        snapshot=snap,
    )
    assert not d.allowed and "not produced by a check" in d.reasons[0]
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(),
        finding=finding(status=FindingStatus.RESOLVED),
        snapshot=snap,
    )
    assert not d.allowed and "already marked" in d.reasons[0]


def test_already_in_desired_state_is_refused():
    snap = {"profiles": [{"name": "Domain", "enabled": True}]}
    d = evaluate_action("win.enable_firewall_profiles", device=device(), finding=finding(), snapshot=snap)
    assert not d.allowed and "already in the desired state" in d.reasons[0]


def test_malformed_snapshot_is_a_denial_not_a_crash():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(),
        finding=finding(),
        snapshot={"profiles": "nope"},
    )
    assert not d.allowed and "could not be interpreted" in d.reasons[0]


def test_globally_disabled():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(),
        finding=finding(),
        snapshot=None,
        config=PolicyConfig(enabled=False),
    )
    assert not d.allowed


# --------------------------------------------------------------- previews


def test_preview_lists_changes_and_hashes_are_bound():
    snap = {"profiles": [{"name": "Public", "enabled": False}]}
    d = evaluate_action("win.enable_firewall_profiles", device=device(), finding=finding(), snapshot=snap)
    p = build_preview(
        "win.enable_firewall_profiles",
        device_id="dev_1",
        finding_id="fnd_1",
        decision=d,
        snapshot=snap,
        now=NOW,
    )
    assert len(p.changes) == 1 and p.changes[0].proposed == "Enabled"
    assert p.risk is RiskLevel.LOW and p.rollback_available and p.requires_admin and not p.requires_reboot
    assert len(p.preview_hash) == 64 and p.expires_at == NOW + timedelta(seconds=600)
    p2 = build_preview(
        "win.enable_firewall_profiles",
        device_id="dev_2",
        finding_id="fnd_1",
        decision=d,
        snapshot=snap,
        now=NOW,
    )
    assert p2.preview_hash != p.preview_hash
    assert p.action.verification_check_id == "win.firewall.enabled"


def test_preview_for_denied_action_has_no_changes():
    d = evaluate_action(
        "win.enable_firewall_profiles",
        device=device(remediation_enabled=False),
        finding=finding(),
        snapshot={"profiles": [{"name": "Public", "enabled": False}]},
    )
    p = build_preview(
        "win.enable_firewall_profiles",
        device_id="dev_1",
        finding_id=None,
        decision=d,
        snapshot={"profiles": [{"name": "Public", "enabled": False}]},
        now=NOW,
    )
    assert not p.decision.allowed and p.changes == []


# ------------------------------------------------------ approval binding


def test_approval_binding_rules():
    exp = NOW + timedelta(minutes=5)
    ok = validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="d",
        expires_at=exp,
        used=False,
        now=NOW,
    )
    assert ok is None
    assert "already been used" in validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="d",
        expires_at=exp,
        used=True,
        now=NOW,
    )
    assert "expired" in validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="d",
        expires_at=exp,
        used=False,
        now=NOW + timedelta(minutes=6),
    )
    assert "does not match" in validate_approval_binding(
        approval_hash="h",
        expected_hash="g",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="d",
        expires_at=exp,
        used=False,
        now=NOW,
    )
    assert "different action or device" in validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="b",
        device_id="d",
        expected_device_id="d",
        expires_at=exp,
        used=False,
        now=NOW,
    )
    assert "different action or device" in validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="e",
        expires_at=exp,
        used=False,
        now=NOW,
    )
    naive = datetime(2026, 12, 31, 12, 0, 0)
    assert "expired" in validate_approval_binding(
        approval_hash="h",
        expected_hash="h",
        action_id="a",
        expected_action_id="a",
        device_id="d",
        expected_device_id="d",
        expires_at=naive,
        used=False,
        now=NOW,
    )


# ----------------------------------------------------------- snapshot safety


@pytest.mark.parametrize(
    "action_id",
    [
        "win.enable_firewall_profiles",
        "win.enable_uac",
        "win.enable_rdp_nla",
        "win.disable_smb1",
        "win.enable_defender_realtime",
    ],
)
def test_rollback_commands_never_contain_unvalidated_input(action_id: str):
    evil = "'; Remove-Item C:\\ -Recurse; '"
    snaps = [
        {"profiles": [{"name": evil, "enabled": True}]},
        {"enable_lua": evil},
        {"user_authentication": evil},
        {"smb1_enabled": evil},
        {"real_time_protection_enabled": evil},
    ]
    for snap in snaps:
        with pytest.raises(SnapshotError):
            validate_snapshot(action_id, snap)
        with pytest.raises(SnapshotError):
            validate_snapshot(action_id, {"profiles": [{"name": "Public", "enabled": "yes"}]})


def test_valid_snapshots_build_expected_rollback():
    fw = get_action("win.enable_firewall_profiles").build_rollback({"profiles": [{"name": "Public", "enabled": False}]})
    assert "-Enabled $false" in fw and "-Name 'Public'" in fw
    assert "-Value 0" in get_action("win.enable_uac").build_rollback({"enable_lua": 0})
    assert "-Value 1" in get_action("win.enable_rdp_nla").build_rollback({"user_authentication": 1})
    smb_back_on = get_action("win.disable_smb1").build_rollback({"smb1_enabled": True})
    smb_back_off = get_action("win.disable_smb1").build_rollback({"smb1_enabled": False})
    assert "EnableSMB1Protocol $true" in smb_back_on and "EnableSMB1Protocol $true" not in smb_back_off
    assert "DisableRealtimeMonitoring $true" in get_action("win.enable_defender_realtime").build_rollback(
        {"real_time_protection_enabled": False}
    )
    assert validate_snapshot("win.enable_uac", {"enable_lua": 1}) == {"enable_lua": 1}


def test_interpret_verify_helpers():
    assert (
        get_action("win.enable_firewall_profiles").interpret_verify({"profiles": [{"enabled": True}]})
        is CheckStatus.PASS
    )
    assert (
        get_action("win.enable_firewall_profiles").interpret_verify({"profiles": [{"enabled": False}]})
        is CheckStatus.FAIL
    )
    assert get_action("win.enable_firewall_profiles").interpret_verify({}) is CheckStatus.ERROR
    assert get_action("win.enable_uac").interpret_verify({"enable_lua": 1}) is CheckStatus.PASS
    assert get_action("win.disable_smb1").interpret_verify({"smb1_enabled": False}) is CheckStatus.PASS
    assert (
        get_action("win.enable_defender_realtime").interpret_verify({"real_time_protection_enabled": True})
        is CheckStatus.PASS
    )
    assert get_action("win.enable_rdp_nla").interpret_verify({"user_authentication": None}) is CheckStatus.ERROR
