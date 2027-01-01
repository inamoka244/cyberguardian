"""Windows collector evaluator tests (pure Python; no Windows required)."""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from cyberguardian.collectors import COLLECTOR_VERSION, evaluate
from cyberguardian.contracts import CheckStatus, Confidence, Severity
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.scoring import score_results

NOW = datetime(2026, 12, 31, tzinfo=UTC)


def healthy_payload() -> dict[str, Any]:
    return {
        "collector_version": COLLECTOR_VERSION,
        "admin": True,
        "os": {
            "caption": "Microsoft Windows 11 Pro",
            "version": "10.0.26200",
            "build_number": "26200",
            "display_version": "25H2",
            "edition_id": "Professional",
        },
        "device": {
            "hostname": "DESKTOP-1",
            "manufacturer": "Lenovo",
            "model": "ThinkPad",
            "domain_joined": False,
            "hypervisor_present": False,
        },
        "defender": {
            "antivirus_enabled": True,
            "real_time_protection_enabled": True,
            "is_tamper_protected": True,
            "signature_last_updated": (NOW - timedelta(hours=2)).isoformat(),
            "maps_reporting": 2,
        },
        "security_center": {"products": [{"name": "Windows Defender", "product_state": 397568}]},
        "firewall": {
            "profiles": [
                {"name": "Domain", "enabled": True, "default_inbound_action": "NotConfigured"},
                {"name": "Private", "enabled": True, "default_inbound_action": "NotConfigured"},
                {"name": "Public", "enabled": True, "default_inbound_action": "NotConfigured"},
            ]
        },
        "secure_boot": {"uefi_secure_boot_enabled": True, "confirm_secure_boot": True},
        "bitlocker": {
            "volumes": [
                {
                    "mount_point": "C:",
                    "volume_status": "FullyEncrypted",
                    "protection_status": "On",
                    "encryption_percentage": 100,
                    "encryption_method": "XtsAes128",
                    "lock_status": "Unlocked",
                }
            ],
            "shell_property": 1,
        },
        "uac": {
            "enable_lua": 1,
            "consent_prompt_behavior_admin": 5,
            "prompt_on_secure_desktop": 1,
            "filter_administrator_token": 0,
        },
        "rdp": {
            "f_deny_ts_connections": 1,
            "user_authentication": 1,
            "security_layer": 1,
            "port_number": 3389,
        },
        "updates": {
            "last_install_time": (NOW - timedelta(days=3)).isoformat(),
            "au_options": None,
            "no_auto_update": None,
            "wuauserv_status": "Running",
            "pending_updates": None,
        },
        "smb": {
            "smb1_enabled": False,
            "smb1_feature_state": "Disabled",
            "client_require_security_signature": True,
        },
        "network": {
            "llmnr_policy": 0,
            "connection_profiles": [
                {"name": "Network", "network_category": "Private", "ipv4_connectivity": "Internet"}
            ],
        },
        "services": {"spooler_status": "Stopped", "spooler_start_type": "Manual"},
        "lsa": {"run_as_ppl": 1},
        "credential_guard": {
            "security_services_running": [2],
            "virtualization_security_status": 2,
            "edition_is_home": False,
        },
        "hvci": {"memory_integrity_enabled": 1},
        "autologin": {"auto_admin_logon": 0, "default_password_present": False},
        "autorun": {"no_drive_type_auto_run": 255},
        "guest": {"enabled": False},
        "smartscreen": {"enabled": True},
        "powershell": {"effective_policy": "RemoteSigned"},
        "screen_lock": {
            "inactivity_limit_seconds": 900,
            "screensaver_active": None,
            "screensaver_is_secure": None,
        },
    }


def by_id(results: list[Any]) -> dict[str, Any]:
    return {r.check_id: r for r in results}


def test_healthy_machine_passes_everything_and_scores_100():
    results = evaluate(healthy_payload(), now=NOW)
    assert [r.check_id for r in results] == [c.id for c in checks_for_scanner("windows")]
    bad = [(r.check_id, r.status, r.observed) for r in results if r.status is not CheckStatus.PASS]
    assert bad == []
    assert score_results(results).score == 100


def test_misconfigured_machine_produces_expected_findings():
    raw = healthy_payload()
    raw["os"] = {
        "caption": "Microsoft Windows 10 Pro",
        "display_version": "22H2",
        "build_number": "19045",
    }
    raw["defender"].update(
        {
            "antivirus_enabled": False,
            "real_time_protection_enabled": False,
            "is_tamper_protected": False,
            "signature_last_updated": (NOW - timedelta(days=10)).isoformat(),
        }
    )
    raw["security_center"] = {"products": []}
    raw["firewall"]["profiles"][2]["enabled"] = False
    raw["firewall"]["profiles"][0]["default_inbound_action"] = "Allow"
    raw["secure_boot"] = {"uefi_secure_boot_enabled": False}
    raw["bitlocker"]["volumes"][0].update(
        {"protection_status": "Off", "volume_status": "FullyDecrypted", "encryption_percentage": 0}
    )
    raw["uac"].update({"enable_lua": 0, "consent_prompt_behavior_admin": 0})
    raw["rdp"].update({"f_deny_ts_connections": 0, "user_authentication": 0})
    raw["updates"]["last_install_time"] = (NOW - timedelta(days=120)).isoformat()
    raw["smb"].update({"smb1_enabled": True, "client_require_security_signature": False})
    raw["network"]["llmnr_policy"] = None
    raw["services"]["spooler_status"] = "Running"
    raw["autologin"].update({"auto_admin_logon": 1, "default_password_present": True})
    raw["guest"]["enabled"] = True
    raw["powershell"]["effective_policy"] = "Unrestricted"
    results = by_id(evaluate(raw, now=NOW))
    expectations = {
        "win.os.supported": CheckStatus.FAIL,
        "win.defender.antivirus_enabled": CheckStatus.FAIL,
        "win.defender.realtime_protection": CheckStatus.FAIL,
        "win.defender.signatures_updated": CheckStatus.FAIL,
        "win.defender.tamper_protection": CheckStatus.WARNING,
        "win.firewall.enabled": CheckStatus.FAIL,
        "win.firewall.default_inbound": CheckStatus.FAIL,
        "win.secure_boot.enabled": CheckStatus.FAIL,
        "win.bitlocker.os_volume": CheckStatus.FAIL,
        "win.uac.enabled": CheckStatus.FAIL,
        "win.uac.admin_prompt": CheckStatus.FAIL,
        "win.rdp.network_level_auth": CheckStatus.FAIL,
        "win.rdp.exposure": CheckStatus.WARNING,
        "win.updates.last_install": CheckStatus.FAIL,
        "win.smb.v1_disabled": CheckStatus.FAIL,
        "win.smb.signing_required": CheckStatus.WARNING,
        "win.network.llmnr_disabled": CheckStatus.WARNING,
        "win.services.print_spooler": CheckStatus.WARNING,
        "win.autologon.disabled": CheckStatus.FAIL,
        "win.guest.disabled": CheckStatus.FAIL,
        "win.powershell.execution_policy": CheckStatus.WARNING,
    }
    for cid, status in expectations.items():
        assert results[cid].status is status, f"{cid}: {results[cid].status} {results[cid].observed}"
    assert results["win.autologon.disabled"].severity is Severity.CRITICAL
    assert results["win.firewall.enabled"].severity is Severity.HIGH  # one profile off, not all
    assert results["win.os.supported"].evidence["end_of_servicing"] == "2025-10-14"
    assert score_results(list(results.values())).score <= 5


def test_all_firewall_profiles_off_is_critical():
    raw = healthy_payload()
    for p in raw["firewall"]["profiles"]:
        p["enabled"] = False
    assert by_id(evaluate(raw, now=NOW))["win.firewall.enabled"].severity is Severity.CRITICAL


def test_non_admin_run_reports_errors_not_findings():
    raw = healthy_payload()
    raw["admin"] = False
    raw["bitlocker"] = {
        "error": "BitLocker status requires administrator rights (or the Shell property was unavailable)."
    }
    raw["smb"] = {"error": "SMB configuration requires administrator rights."}
    results = by_id(evaluate(raw, now=NOW))
    for cid in ("win.bitlocker.os_volume", "win.smb.v1_disabled", "win.smb.signing_required"):
        assert results[cid].status is CheckStatus.ERROR, cid
        assert results[cid].severity is None
        assert "administrator" in results[cid].message.lower()
    assert results["win.smb.v1_disabled"].remediation is None
    summary = score_results(list(results.values()))
    assert summary.score == 100  # inconclusive checks never penalise
    assert summary.coverage < 1.0


def test_bitlocker_shell_property_fallback_without_admin():
    raw = healthy_payload()
    raw["admin"] = False
    raw["bitlocker"] = {"volumes": [], "shell_property": 2}
    assert by_id(evaluate(raw, now=NOW))["win.bitlocker.os_volume"].status is CheckStatus.FAIL
    raw["bitlocker"] = {"volumes": [], "shell_property": 3}
    assert by_id(evaluate(raw, now=NOW))["win.bitlocker.os_volume"].status is CheckStatus.WARNING
    raw["bitlocker"] = {"volumes": [], "shell_property": 1}
    assert by_id(evaluate(raw, now=NOW))["win.bitlocker.os_volume"].status is CheckStatus.PASS


def test_third_party_antivirus_counts_as_protection():
    raw = healthy_payload()
    raw["defender"] = {"error": "The Windows Defender service is not running."}
    raw["security_center"] = {"products": [{"name": "Kaspersky", "product_state": 266240}]}  # enabled bit set
    results = by_id(evaluate(raw, now=NOW))
    assert results["win.defender.antivirus_enabled"].status is CheckStatus.PASS
    assert results["win.defender.realtime_protection"].status is CheckStatus.UNKNOWN
    raw["security_center"] = {"products": [{"name": "Disabled AV", "product_state": 262144}]}
    assert by_id(evaluate(raw, now=NOW))["win.defender.antivirus_enabled"].status is CheckStatus.ERROR


def test_os_lifecycle_edge_cases():
    raw = healthy_payload()
    raw["os"] = {"caption": "Microsoft Windows 11 Enterprise", "display_version": "24H2"}
    r = by_id(evaluate(raw, now=NOW))["win.os.supported"]
    assert r.status is CheckStatus.PASS and r.confidence is Confidence.MEDIUM
    raw["os"] = {"caption": "Microsoft Windows 11 Enterprise", "display_version": "23H2"}
    assert (
        by_id(evaluate(raw, now=NOW))["win.os.supported"].status is CheckStatus.WARNING
    )  # Home/Pro date passed > 1 year ago
    raw["os"] = {"caption": "Microsoft Windows 11 Pro", "display_version": "99H9"}
    assert by_id(evaluate(raw, now=NOW))["win.os.supported"].status is CheckStatus.UNKNOWN
    raw["os"] = {"caption": "Microsoft Windows Server 2022 Standard", "display_version": ""}
    assert by_id(evaluate(raw, now=NOW))["win.os.supported"].status is CheckStatus.UNKNOWN
    raw["os"] = {"caption": "Microsoft Windows 11 Pro", "display_version": "24H2"}
    assert by_id(evaluate(dict(raw), now=NOW))["win.os.supported"].status is CheckStatus.FAIL  # ended 2026-10-14
    r = by_id(evaluate(dict(raw), now=datetime(2026, 9, 1, tzinfo=UTC)))["win.os.supported"]
    assert r.status is CheckStatus.WARNING  # 43 days left
    raw["os"] = {"caption": "Microsoft Windows 11 Pro", "display_version": "25H2"}
    assert by_id(evaluate(dict(raw), now=NOW))["win.os.supported"].status is CheckStatus.PASS  # until 2027-10-13


def test_updates_staleness_thresholds_and_pending():
    raw = healthy_payload()
    raw["updates"]["last_install_time"] = (NOW - timedelta(days=45)).isoformat()
    assert by_id(evaluate(raw, now=NOW))["win.updates.last_install"].status is CheckStatus.WARNING
    raw["updates"]["last_install_time"] = (NOW - timedelta(days=100)).isoformat()
    assert by_id(evaluate(raw, now=NOW))["win.updates.last_install"].status is CheckStatus.FAIL
    raw["updates"]["last_install_time"] = None
    assert by_id(evaluate(raw, now=NOW))["win.updates.last_install"].status is CheckStatus.UNKNOWN
    raw["updates"].update({"last_install_time": (NOW - timedelta(days=1)).isoformat(), "pending_updates": 5})
    assert by_id(evaluate(raw, now=NOW))["win.updates.last_install"].status is CheckStatus.WARNING
    raw["updates"].update({"pending_updates": None, "no_auto_update": 1})
    assert by_id(evaluate(raw, now=NOW))["win.updates.automatic"].status is CheckStatus.FAIL


def test_missing_or_not_supported_sections():
    raw = healthy_payload()
    del raw["guest"]
    raw["credential_guard"] = {
        "not_supported": True,
        "reason": "Win32_DeviceGuard is not available",
    }
    results = by_id(evaluate(raw, now=NOW))
    assert results["win.guest.disabled"].status is CheckStatus.ERROR
    assert results["win.credential_guard"].status is CheckStatus.NOT_SUPPORTED
    assert results["win.credential_guard"].severity is None


def test_virtual_machine_gets_an_informational_warning():
    raw = healthy_payload()
    raw["device"]["hypervisor_present"] = True
    results = by_id(evaluate(raw, now=NOW))
    assert results["win.device.information"].status is CheckStatus.WARNING
    assert score_results(list(results.values())).score == 100  # informational never penalises


def test_evaluate_rejects_bad_payloads():
    with pytest.raises(ValueError, match="JSON object"):
        evaluate(["not", "a", "dict"])  # type: ignore[arg-type]
    raw = healthy_payload()
    raw["collector_version"] = 99
    with pytest.raises(ValueError, match="collector version"):
        evaluate(raw)


def test_evaluate_does_not_mutate_input():
    raw = healthy_payload()
    snapshot = copy.deepcopy(raw)
    evaluate(raw, now=NOW)
    assert raw == snapshot


def test_every_result_has_catalogue_metadata():
    for r in evaluate(healthy_payload(), now=NOW):
        assert r.title and r.check_id.startswith("win.")
        if r.status in (CheckStatus.FAIL, CheckStatus.WARNING):
            assert r.severity is not None and r.remediation is not None and r.references
