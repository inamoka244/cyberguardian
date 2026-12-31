"""Evaluate raw Windows collector output against the check catalogue.

The collector script (``collect.ps1``) only *reads* system state and emits JSON.
All interpretation lives here, as pure functions, so the rules can be unit-tested
on any platform with recorded payloads.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

from cyberguardian.contracts.checks import CheckResult
from cyberguardian.contracts.enums import CheckStatus, Confidence, Severity
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.verdicts import verdict

COLLECTOR_VERSION = 1

#: Microsoft lifecycle "end of servicing" dates for Home and Pro editions.
#: Source: https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro
#:          https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro
WINDOWS_EOL: dict[tuple[str, str], date] = {
    ("Windows 10", "22H2"): date(2025, 10, 14),
    ("Windows 11", "21H2"): date(2023, 10, 11),
    ("Windows 11", "22H2"): date(2024, 10, 9),
    ("Windows 11", "23H2"): date(2025, 11, 12),
    ("Windows 11", "24H2"): date(2026, 10, 14),
    ("Windows 11", "25H2"): date(2027, 10, 13),
    ("Windows 11", "26H1"): date(2028, 3, 15),
    ("Windows 11", "26H2"): date(2028, 10, 10),
}
HOME_PRO_MARKERS = ("Home", "Pro", "Professional")
BUSINESS_EDITION_MARKERS = ("Enterprise", "Education", "LTSC", "SE")
STALE_UPDATE_DAYS_MEDIUM = 30
STALE_UPDATE_DAYS_HIGH = 90
SIGNATURE_STALE_DAYS_MEDIUM = 3
SIGNATURE_STALE_DAYS_HIGH = 7


class Section:
    """Wrapper around one collector section with convenience accessors."""

    def __init__(self, raw: dict[str, Any], name: str) -> None:
        self.name = name
        self.data = raw.get(name)
        if isinstance(self.data, dict):
            self.error: str | None = self.data.get("error")
            self.not_supported = bool(self.data.get("not_supported"))
        else:
            self.error = None
            self.not_supported = False

    @property
    def ok(self) -> bool:
        return isinstance(self.data, dict) and not self.error and not self.not_supported

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default) if isinstance(self.data, dict) else default

    def inconclusive(self, check_id: str) -> CheckResult | None:
        """Return an ERROR / NOT_SUPPORTED result for *check_id* if this section is unusable."""
        if self.ok:
            return None
        if self.not_supported or (isinstance(self.data, dict) and self.data.get("not_supported")):
            return verdict(
                check_id,
                CheckStatus.NOT_SUPPORTED,
                observed=str(self.get("reason", "Not supported on this system")),
                message="This check does not apply to this Windows edition or hardware.",
            )
        if isinstance(self.data, dict) and self.error:
            msg = f"Collector error: {self.error}"
            if (
                "administrator" in self.error.lower()
                or "access is denied" in self.error.lower()
                or "elevat" in self.error.lower()
            ):
                msg += ". Run the agent as administrator to collect this information."
            return verdict(check_id, CheckStatus.ERROR, observed=self.error, message=msg, error=self.error)
        return verdict(
            check_id,
            CheckStatus.ERROR,
            observed="Collector returned no data",
            message="The collector did not return data for this check.",
            error="missing section",
        )


def _is_admin_error(raw: dict[str, Any]) -> bool:
    return not raw.get("admin", False)


# --------------------------------------------------------------------- sections


def _eval_os(raw: dict[str, Any], results: dict[str, CheckResult], today: date) -> None:
    sec = Section(raw, "os")
    inconclusive = sec.inconclusive("win.os.supported")
    if inconclusive:
        results["win.os.supported"] = inconclusive
        return
    caption = str(sec.get("caption") or "")
    display = str(sec.get("display_version") or "")
    build = str(sec.get("build_number") or "")
    family = "Windows 11" if "Windows 11" in caption else "Windows 10" if "Windows 10" in caption else None
    evidence: dict[str, Any] = {
        "caption": caption,
        "display_version": display,
        "build": build,
        "edition_id": sec.get("edition_id"),
    }
    if family is None:
        results["win.os.supported"] = verdict(
            "win.os.supported",
            CheckStatus.UNKNOWN,
            observed=caption or "Unknown Windows version",
            message="Lifecycle is only evaluated for Windows 10 and 11 client editions.",
            evidence=evidence,
        )
        return
    eol = WINDOWS_EOL.get((family, display))
    if eol is None:
        results["win.os.supported"] = verdict(
            "win.os.supported",
            CheckStatus.UNKNOWN,
            observed=f"{family} {display or build}",
            message="No lifecycle data for this version yet; verify on the Microsoft lifecycle site.",
            evidence=evidence,
        )
        return
    evidence["end_of_servicing"] = eol.isoformat()
    edition_home_pro = any(m in caption for m in HOME_PRO_MARKERS) and not any(
        m in caption for m in BUSINESS_EDITION_MARKERS
    )
    days_left = (eol - today).days
    if edition_home_pro:
        if days_left < 0:
            results["win.os.supported"] = verdict(
                "win.os.supported",
                CheckStatus.FAIL,
                observed=f"{caption} {display} reached end of servicing on {eol.isoformat()}",
                message="This Windows version no longer receives security updates.",
                evidence=evidence,
            )
        elif days_left <= 60:
            results["win.os.supported"] = verdict(
                "win.os.supported",
                CheckStatus.WARNING,
                observed=f"{caption} {display} reaches end of servicing in {days_left} day(s)",
                message="Plan the upgrade to a newer release.",
                evidence=evidence,
            )
        else:
            results["win.os.supported"] = verdict(
                "win.os.supported",
                CheckStatus.PASS,
                observed=f"{caption} {display} is supported until {eol.isoformat()}",
                evidence=evidence,
            )
        return
    if days_left < -365:
        results["win.os.supported"] = verdict(
            "win.os.supported",
            CheckStatus.WARNING,
            observed=f"{caption} {display} may be out of servicing",
            message=(
                "The Home/Pro lifecycle for this release ended more than a year ago; "
                "verify the Enterprise/Education lifecycle for your edition."
            ),
            confidence=Confidence.MEDIUM,
            evidence=evidence,
        )
    else:
        results["win.os.supported"] = verdict(
            "win.os.supported",
            CheckStatus.PASS,
            observed=(
                f"{caption} {display} (Home/Pro servicing ends {eol.isoformat()}; "
                "business editions typically run longer)"
            ),
            confidence=Confidence.MEDIUM,
            evidence=evidence,
        )


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _eval_updates(raw: dict[str, Any], results: dict[str, CheckResult], now: datetime) -> None:
    sec = Section(raw, "updates")
    inc = sec.inconclusive("win.updates.last_install")
    if inc is not None:
        results["win.updates.last_install"] = inc
    else:
        last = _parse_datetime(sec.get("last_install_time"))
        if last is None:
            results["win.updates.last_install"] = verdict(
                "win.updates.last_install",
                CheckStatus.UNKNOWN,
                observed="Last update installation time is unknown",
                message=(
                    "Windows has not recorded a successful update installation (common on freshly installed devices)."
                ),
            )
        else:
            age = (now - last).days
            ev = {
                "last_install": last.isoformat(),
                "age_days": age,
                "pending_updates": sec.get("pending_updates"),
            }
            if age > STALE_UPDATE_DAYS_HIGH:
                results["win.updates.last_install"] = verdict(
                    "win.updates.last_install",
                    CheckStatus.FAIL,
                    observed=f"Last update installed {age} day(s) ago",
                    evidence=ev,
                )
            elif age > STALE_UPDATE_DAYS_MEDIUM:
                results["win.updates.last_install"] = verdict(
                    "win.updates.last_install",
                    CheckStatus.WARNING,
                    observed=f"Last update installed {age} day(s) ago",
                    evidence=ev,
                )
            else:
                results["win.updates.last_install"] = verdict(
                    "win.updates.last_install",
                    CheckStatus.PASS,
                    observed=f"Last update installed {age} day(s) ago",
                    evidence=ev,
                )
            if (
                sec.get("pending_updates")
                and isinstance(sec.get("pending_updates"), int)
                and sec.get("pending_updates") > 0
            ):
                results["win.updates.last_install"] = verdict(
                    "win.updates.last_install",
                    CheckStatus.WARNING,
                    observed=f"{sec.get('pending_updates')} update(s) pending; last install {age} day(s) ago",
                    message="Install the pending updates and restart.",
                    evidence=ev,
                )

    inc = sec.inconclusive("win.updates.automatic")
    au = sec.get("au_options")
    no_auto = sec.get("no_auto_update")
    service_status = sec.get("wuauserv_status")
    if inc is not None and not sec.ok:
        results["win.updates.automatic"] = inc
    else:
        ev = {"au_options": au, "no_auto_update": no_auto, "wuauserv_status": service_status}
        if no_auto in (1, "1", True) or au in (1, "1"):
            results["win.updates.automatic"] = verdict(
                "win.updates.automatic",
                CheckStatus.FAIL,
                observed="Automatic updates are disabled by policy",
                evidence=ev,
            )
        elif service_status and str(service_status).lower() not in ("running", "ok"):
            results["win.updates.automatic"] = verdict(
                "win.updates.automatic",
                CheckStatus.WARNING,
                observed=f"Windows Update service is {service_status}",
                evidence=ev,
            )
        else:
            results["win.updates.automatic"] = verdict(
                "win.updates.automatic",
                CheckStatus.PASS,
                observed="Automatic updates are not disabled by policy"
                + (f" (AUOptions={au})" if au is not None else ""),
                evidence=ev,
            )


def _eval_defender(raw: dict[str, Any], results: dict[str, CheckResult], now: datetime) -> None:
    sec = Section(raw, "defender")
    av_sec = Section(raw, "security_center")
    third_party: list[dict[str, Any]] = list(av_sec.get("products") or []) if av_sec.ok else []
    third_party_active = bool(third_party) and any(_product_enabled(p) for p in third_party)
    if sec.ok:
        enabled = bool(sec.get("antivirus_enabled"))
        realtime = bool(sec.get("real_time_protection_enabled"))
        if enabled or third_party_active:
            results["win.defender.antivirus_enabled"] = verdict(
                "win.defender.antivirus_enabled",
                CheckStatus.PASS,
                observed=(
                    "Microsoft Defender Antivirus is enabled"
                    if enabled
                    else "Third-party antivirus is active: " + ", ".join(p.get("name", "?") for p in third_party)
                ),
                evidence={
                    "defender_enabled": enabled,
                    "third_party": [p.get("name") for p in (third_party or [])],
                },
            )
        else:
            results["win.defender.antivirus_enabled"] = verdict(
                "win.defender.antivirus_enabled",
                CheckStatus.FAIL,
                observed="No antivirus is enabled",
                message="Microsoft Defender is disabled and no third-party antivirus is registered.",
                evidence={
                    "defender_enabled": False,
                    "third_party": [p.get("name") for p in (third_party or [])],
                },
            )
        if realtime:
            results["win.defender.realtime_protection"] = verdict(
                "win.defender.realtime_protection",
                CheckStatus.PASS,
                observed="Real-time protection is on",
                evidence={"real_time_protection_enabled": True},
            )
        elif third_party_active and not enabled:
            results["win.defender.realtime_protection"] = verdict(
                "win.defender.realtime_protection",
                CheckStatus.PASS,
                observed="Handled by third-party antivirus",
                confidence=Confidence.MEDIUM,
            )
        else:
            results["win.defender.realtime_protection"] = verdict(
                "win.defender.realtime_protection",
                CheckStatus.FAIL,
                observed="Real-time protection is off",
                evidence={"real_time_protection_enabled": False},
            )
        sig = _parse_datetime(sec.get("signature_last_updated"))
        if sig is None:
            results["win.defender.signatures_updated"] = verdict(
                "win.defender.signatures_updated",
                CheckStatus.UNKNOWN,
                observed="Signature age is unknown",
            )
        else:
            age = max((now - sig).days, 0)
            ev = {
                "signature_last_updated": sig.isoformat(),
                "age_days": age,
                "signature_version": sec.get("signature_version"),
            }
            status = (
                CheckStatus.FAIL
                if age > SIGNATURE_STALE_DAYS_HIGH
                else CheckStatus.WARNING
                if age > SIGNATURE_STALE_DAYS_MEDIUM
                else CheckStatus.PASS
            )
            results["win.defender.signatures_updated"] = verdict(
                "win.defender.signatures_updated",
                status,
                observed=f"Security intelligence is {age} day(s) old",
                evidence=ev,
            )
        results["win.defender.tamper_protection"] = (
            verdict(
                "win.defender.tamper_protection",
                CheckStatus.PASS,
                observed="Tamper protection is on",
            )
            if sec.get("is_tamper_protected")
            else verdict(
                "win.defender.tamper_protection",
                CheckStatus.WARNING,
                observed="Tamper protection is off",
            )
        )
        maps = sec.get("maps_reporting")
        cloud_on = maps not in (0, "0", "Disabled", None) if maps is not None else bool(sec.get("cloud_protection"))
        results["win.defender.cloud_protection"] = (
            verdict(
                "win.defender.cloud_protection",
                CheckStatus.PASS,
                observed=f"Cloud-delivered protection: {maps}",
            )
            if cloud_on
            else verdict(
                "win.defender.cloud_protection",
                CheckStatus.WARNING,
                observed="Cloud-delivered protection is disabled",
                evidence={"maps_reporting": maps},
            )
        )
    elif third_party_active:
        results["win.defender.antivirus_enabled"] = verdict(
            "win.defender.antivirus_enabled",
            CheckStatus.PASS,
            observed="Third-party antivirus is active: " + ", ".join(p.get("name", "?") for p in third_party),
            evidence={"third_party": [p.get("name") for p in third_party]},
        )
        for cid in (
            "win.defender.realtime_protection",
            "win.defender.signatures_updated",
            "win.defender.tamper_protection",
            "win.defender.cloud_protection",
        ):
            results[cid] = verdict(
                cid,
                CheckStatus.UNKNOWN,
                observed="Microsoft Defender status unavailable; third-party antivirus is handling protection",
                message="Defender status could not be read: " + str(sec.error or "no data"),
                confidence=Confidence.LOW,
            )
    else:
        for cid in (
            "win.defender.antivirus_enabled",
            "win.defender.realtime_protection",
            "win.defender.signatures_updated",
            "win.defender.tamper_protection",
            "win.defender.cloud_protection",
        ):
            results[cid] = sec.inconclusive(cid) or verdict(
                cid, CheckStatus.ERROR, message="Defender status unavailable"
            )


def _product_enabled(product: dict[str, Any]) -> bool:
    state = product.get("product_state")
    if isinstance(state, int):
        return (state & 0x1000) != 0  # bit 12: enabled
    return bool(product.get("enabled"))


def _eval_firewall(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "firewall")
    inc = sec.inconclusive("win.firewall.enabled")
    if inc:
        results["win.firewall.enabled"] = inc
        results["win.firewall.default_inbound"] = sec.inconclusive("win.firewall.default_inbound") or inc
        return
    profiles = sec.get("profiles") or []
    enabled = {str(p.get("name") or "?"): bool(p.get("enabled")) for p in profiles if isinstance(p, dict)}
    disabled = sorted(n for n, on in enabled.items() if not on)
    ev = {"profiles": enabled}
    if not enabled:
        results["win.firewall.enabled"] = verdict(
            "win.firewall.enabled",
            CheckStatus.ERROR,
            observed="No firewall profiles returned",
            error="empty profiles",
        )
    elif disabled:
        all_off = len(disabled) == len(enabled)
        results["win.firewall.enabled"] = verdict(
            "win.firewall.enabled",
            CheckStatus.FAIL,
            observed=f"Firewall disabled for: {', '.join(disabled)}",
            evidence=ev,
            severity=Severity.CRITICAL if all_off else Severity.HIGH,
        )
    else:
        results["win.firewall.enabled"] = verdict(
            "win.firewall.enabled",
            CheckStatus.PASS,
            observed="All firewall profiles are enabled",
            evidence=ev,
        )
    allowing = sorted(
        str(p.get("name") or "?")
        for p in profiles
        if isinstance(p, dict) and str(p.get("default_inbound_action", "NotConfigured")).lower() == "allow"
    )
    results["win.firewall.default_inbound"] = (
        verdict(
            "win.firewall.default_inbound",
            CheckStatus.FAIL,
            observed=f"Default inbound action is Allow for: {', '.join(allowing)}",
            evidence={"default_inbound_allow": allowing},
        )
        if allowing
        else verdict(
            "win.firewall.default_inbound",
            CheckStatus.PASS,
            observed="Default inbound action is Block for all profiles",
            evidence={"default_inbound_allow": []},
        )
    )


def _eval_secure_boot(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "secure_boot")
    inc = sec.inconclusive("win.secure_boot.enabled")
    if inc:
        results["win.secure_boot.enabled"] = inc
        return
    enabled = sec.get("uefi_secure_boot_enabled")
    if enabled is True:
        results["win.secure_boot.enabled"] = verdict(
            "win.secure_boot.enabled",
            CheckStatus.PASS,
            observed="Secure Boot is enabled",
            evidence={
                "uefi_secure_boot_enabled": True,
                "confirm_secure_boot": sec.get("confirm_secure_boot"),
            },
        )
    elif enabled is False:
        results["win.secure_boot.enabled"] = verdict(
            "win.secure_boot.enabled",
            CheckStatus.FAIL,
            observed="Secure Boot is disabled",
            message="Secure Boot can be enabled in the UEFI firmware if Windows was installed in UEFI mode.",
            evidence={
                "uefi_secure_boot_enabled": False,
                "confirm_secure_boot": sec.get("confirm_secure_boot"),
            },
        )
    else:
        results["win.secure_boot.enabled"] = verdict(
            "win.secure_boot.enabled",
            CheckStatus.UNKNOWN,
            observed="Secure Boot state is unknown",
            message="Legacy BIOS systems do not support Secure Boot.",
        )


def _eval_bitlocker(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "bitlocker")
    inc = sec.inconclusive("win.bitlocker.os_volume")
    volumes = sec.get("volumes") if sec.ok else None
    if volumes:
        os_vol = next(
            (v for v in volumes if str(v.get("mount_point", "")).upper().startswith("C:")),
            volumes[0],
        )
        protection = str(os_vol.get("protection_status", "")).lower()
        status = str(os_vol.get("volume_status", "")).lower()
        pct = os_vol.get("encryption_percentage")
        ev = {
            "volume": os_vol.get("mount_point"),
            "protection_status": os_vol.get("protection_status"),
            "volume_status": os_vol.get("volume_status"),
            "encryption_percentage": pct,
            "encryption_method": os_vol.get("encryption_method"),
        }
        if protection == "on" and (pct is None or pct == 100 or pct == "100"):
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.PASS,
                observed=f"OS volume {ev['volume']} encrypted ({ev['encryption_method'] or 'BitLocker'})",
                evidence=ev,
            )
        elif protection in ("encrypting", "decrypting", "waiting_for_activation") or (
            isinstance(pct, (int, float)) and 0 < pct < 100
        ):
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.WARNING,
                observed=f"OS volume {ev['volume']}: {protection or status} ({pct}%)",
                evidence=ev,
            )
        else:
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.FAIL,
                observed=f"OS volume {ev['volume']} is not encrypted ({status or protection or 'off'})",
                evidence=ev,
            )
        return
    shell_prop = sec.get("shell_property")
    if shell_prop is not None:
        # Shell property values: 1 On, 2 Off, 3 Encrypting, 4 Decrypting, 5 Suspended, 6 On (locked)... 0/None unknown
        ev = {"shell_property": shell_prop}
        if shell_prop in (1, 6):
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.PASS,
                observed="OS volume encrypted (device encryption on)",
                evidence=ev,
            )
        elif shell_prop in (3, 5):
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.WARNING,
                observed="OS volume encryption in progress or suspended",
                evidence=ev,
            )
        elif shell_prop in (2, 4):
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.FAIL,
                observed="OS volume is not encrypted",
                evidence=ev,
            )
        else:
            results["win.bitlocker.os_volume"] = verdict(
                "win.bitlocker.os_volume",
                CheckStatus.UNKNOWN,
                observed=f"Device encryption state {shell_prop}",
                evidence=ev,
            )
        return
    results["win.bitlocker.os_volume"] = inc or verdict(
        "win.bitlocker.os_volume",
        CheckStatus.ERROR,
        message="BitLocker status unavailable",
        error="no volume data",
    )


def _eval_uac(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "uac")
    inc = sec.inconclusive("win.uac.enabled")
    if inc:
        results["win.uac.enabled"] = inc
        results["win.uac.admin_prompt"] = sec.inconclusive("win.uac.admin_prompt") or inc
        return
    lua = sec.get("enable_lua")
    ev = {
        k: sec.get(k)
        for k in (
            "enable_lua",
            "consent_prompt_behavior_admin",
            "prompt_on_secure_desktop",
            "filter_administrator_token",
        )
    }
    results["win.uac.enabled"] = (
        verdict(
            "win.uac.enabled",
            CheckStatus.PASS,
            observed="User Account Control is enabled",
            evidence=ev,
        )
        if lua in (1, "1", True)
        else verdict(
            "win.uac.enabled",
            CheckStatus.FAIL,
            observed="User Account Control is disabled (EnableLUA=0)",
            evidence=ev,
        )
    )
    consent = sec.get("consent_prompt_behavior_admin")
    prompt_desktop = sec.get("prompt_on_secure_desktop")
    if consent in (0, "0"):
        results["win.uac.admin_prompt"] = verdict(
            "win.uac.admin_prompt",
            CheckStatus.FAIL,
            observed="Administrators elevate without a prompt (ConsentPromptBehaviorAdmin=0)",
            evidence=ev,
        )
    elif prompt_desktop in (0, "0") and lua in (1, "1", True):
        results["win.uac.admin_prompt"] = verdict(
            "win.uac.admin_prompt",
            CheckStatus.WARNING,
            observed="UAC prompts are not shown on the secure desktop",
            evidence=ev,
        )
    else:
        results["win.uac.admin_prompt"] = verdict(
            "win.uac.admin_prompt",
            CheckStatus.PASS,
            observed=f"ConsentPromptBehaviorAdmin={consent}; PromptOnSecureDesktop={prompt_desktop}",
            evidence=ev,
        )


def _eval_rdp(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "rdp")
    inc = sec.inconclusive("win.rdp.network_level_auth")
    if inc:
        results["win.rdp.network_level_auth"] = inc
        results["win.rdp.exposure"] = sec.inconclusive("win.rdp.exposure") or inc
        return
    enabled = sec.get("f_deny_ts_connections") in (0, "0", False)
    nla = sec.get("user_authentication") in (1, "1", True)
    ev = {
        "rdp_enabled": enabled,
        "network_level_auth": nla,
        "security_layer": sec.get("security_layer"),
        "port": sec.get("port_number"),
    }
    if not enabled:
        results["win.rdp.network_level_auth"] = verdict(
            "win.rdp.network_level_auth",
            CheckStatus.PASS,
            observed="Remote Desktop is disabled",
            evidence=ev,
        )
        results["win.rdp.exposure"] = verdict(
            "win.rdp.exposure", CheckStatus.PASS, observed="Remote Desktop is disabled", evidence=ev
        )
        return
    results["win.rdp.network_level_auth"] = (
        verdict(
            "win.rdp.network_level_auth",
            CheckStatus.PASS,
            observed="Remote Desktop is enabled and requires Network Level Authentication",
            evidence=ev,
        )
        if nla
        else verdict(
            "win.rdp.network_level_auth",
            CheckStatus.FAIL,
            observed="Remote Desktop is enabled without Network Level Authentication",
            evidence=ev,
        )
    )
    results["win.rdp.exposure"] = verdict(
        "win.rdp.exposure",
        CheckStatus.WARNING,
        observed="Remote Desktop is enabled on this device",
        message="Disable Remote Desktop if it is not needed, and never expose port 3389 to the internet.",
        evidence=ev,
    )


def _eval_smb(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "smb")
    inc = sec.inconclusive("win.smb.v1_disabled")
    if inc:
        results["win.smb.v1_disabled"] = inc
    else:
        smb1 = sec.get("smb1_enabled")
        if smb1 is None:
            results["win.smb.v1_disabled"] = verdict(
                "win.smb.v1_disabled",
                CheckStatus.UNKNOWN,
                observed="SMBv1 state is unknown",
                message="Run the agent as administrator to read the SMB server configuration.",
            )
        else:
            results["win.smb.v1_disabled"] = (
                verdict(
                    "win.smb.v1_disabled",
                    CheckStatus.PASS,
                    observed="SMBv1 is disabled on the server",
                    evidence={
                        "smb1_enabled": False,
                        "feature_state": sec.get("smb1_feature_state"),
                    },
                )
                if smb1 is False
                else verdict(
                    "win.smb.v1_disabled",
                    CheckStatus.FAIL,
                    observed="SMBv1 is enabled",
                    evidence={"smb1_enabled": True, "feature_state": sec.get("smb1_feature_state")},
                )
            )
    inc = sec.inconclusive("win.smb.signing_required")
    signing = sec.get("client_require_security_signature")
    if signing is None:
        results["win.smb.signing_required"] = inc or verdict(
            "win.smb.signing_required",
            CheckStatus.UNKNOWN,
            observed="SMB signing requirement is unknown",
        )
    else:
        results["win.smb.signing_required"] = (
            verdict(
                "win.smb.signing_required",
                CheckStatus.PASS,
                observed="SMB client signing is required",
            )
            if signing
            else verdict(
                "win.smb.signing_required",
                CheckStatus.WARNING,
                observed="SMB client signing is not required",
            )
        )


def _eval_network(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "network")
    inc = sec.inconclusive("win.network.llmnr_disabled")
    if inc:
        results["win.network.llmnr_disabled"] = inc
    else:
        llmnr = sec.get("llmnr_policy")
        profiles = sec.get("connection_profiles") or []
        ev = {
            "llmnr_policy": llmnr,
            "network_profiles": [p.get("network_category") for p in profiles if isinstance(p, dict)],
        }
        if llmnr in (0, "0"):
            results["win.network.llmnr_disabled"] = verdict(
                "win.network.llmnr_disabled",
                CheckStatus.PASS,
                observed="LLMNR is disabled by policy",
                evidence=ev,
            )
        elif llmnr in (None, "not_configured"):
            results["win.network.llmnr_disabled"] = verdict(
                "win.network.llmnr_disabled",
                CheckStatus.WARNING,
                observed="LLMNR is not disabled (policy not configured)",
                evidence=ev,
            )
        else:
            results["win.network.llmnr_disabled"] = verdict(
                "win.network.llmnr_disabled",
                CheckStatus.WARNING,
                observed=f"LLMNR enabled (policy={llmnr})",
                evidence=ev,
            )


def _eval_services(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "services")
    inc = sec.inconclusive("win.services.print_spooler")
    if inc:
        results["win.services.print_spooler"] = inc
        return
    status = str(sec.get("spooler_status") or "").lower()
    results["win.services.print_spooler"] = (
        verdict(
            "win.services.print_spooler",
            CheckStatus.WARNING,
            observed=f"Print Spooler is {status}",
            evidence={"spooler_status": status, "start_type": sec.get("spooler_start_type")},
        )
        if status == "running"
        else verdict(
            "win.services.print_spooler",
            CheckStatus.PASS,
            observed=f"Print Spooler is {status or 'stopped'}",
        )
    )


def _binary_setting(sec: Section, check_id: str, label: str, present_pass: bool = True) -> CheckResult:
    inc = sec.inconclusive(check_id)
    if inc:
        return inc
    value = sec.get(label)
    if value is None:
        return verdict(check_id, CheckStatus.UNKNOWN, observed=f"{label} is unknown")
    on = value in (1, "1", True)
    return verdict(
        check_id,
        CheckStatus.PASS if on else CheckStatus.WARNING,
        observed=f"{label}={'enabled' if on else 'not enabled'}",
        evidence={label: value},
    )


def _eval_hardening(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    lsa = Section(raw, "lsa")
    results["win.lsa.protection"] = _binary_setting(lsa, "win.lsa.protection", "run_as_ppl")
    cg = Section(raw, "credential_guard")
    inc = cg.inconclusive("win.credential_guard")
    if inc:
        results["win.credential_guard"] = inc
    else:
        running = cg.get("security_services_running") or []
        on = 2 in running or 2 in (running if isinstance(running, list) else [])
        results["win.credential_guard"] = (
            verdict(
                "win.credential_guard",
                CheckStatus.PASS,
                observed="Credential Guard is running",
                evidence={"security_services_running": running},
            )
            if on
            else verdict(
                "win.credential_guard",
                CheckStatus.WARNING,
                observed="Credential Guard is not running"
                + (" (not available on Home editions)" if cg.get("edition_is_home") else ""),
                evidence={"security_services_running": running},
            )
        )
    hvci = Section(raw, "hvci")
    inc = hvci.inconclusive("win.hvci.memory_integrity")
    results["win.hvci.memory_integrity"] = inc or (
        verdict(
            "win.hvci.memory_integrity",
            CheckStatus.PASS if hvci.get("memory_integrity_enabled") in (1, "1", True) else CheckStatus.WARNING,
            observed="Memory integrity "
            + ("enabled" if hvci.get("memory_integrity_enabled") in (1, "1", True) else "not enabled"),
            evidence={"memory_integrity_enabled": hvci.get("memory_integrity_enabled")},
        )
    )
    auto = Section(raw, "autologin")
    inc = auto.inconclusive("win.autologon.disabled")
    if inc:
        results["win.autologon.disabled"] = inc
    else:
        on = auto.get("auto_admin_logon") in (1, "1", True)
        results["win.autologon.disabled"] = (
            verdict(
                "win.autologon.disabled",
                CheckStatus.FAIL,
                observed="Automatic logon is enabled"
                + (" with a stored password" if auto.get("default_password_present") else ""),
                message="A password is stored in the registry in a reversible form.",
                evidence={
                    "auto_admin_logon": auto.get("auto_admin_logon"),
                    "default_password_present": bool(auto.get("default_password_present")),
                },
            )
            if on
            else verdict(
                "win.autologon.disabled",
                CheckStatus.PASS,
                observed="Automatic logon is disabled",
                evidence={"auto_admin_logon": auto.get("auto_admin_logon")},
            )
        )
    ar = Section(raw, "autorun")
    inc = ar.inconclusive("win.autorun.disabled")
    if inc:
        results["win.autorun.disabled"] = inc
    else:
        value = ar.get("no_drive_type_auto_run")
        results["win.autorun.disabled"] = (
            verdict(
                "win.autorun.disabled",
                CheckStatus.PASS,
                observed="AutoRun is disabled for all drive types",
                evidence={"no_drive_type_auto_run": value},
            )
            if value in (0xFF, 255, "255", 0xBD, 189, "189")
            else verdict(
                "win.autorun.disabled",
                CheckStatus.WARNING,
                observed="AutoRun policy is not configured",
                evidence={"no_drive_type_auto_run": value},
            )
        )
    ss = Section(raw, "smartscreen")
    results["win.smartscreen.enabled"] = _binary_setting(ss, "win.smartscreen.enabled", "enabled")
    ps = Section(raw, "powershell")
    inc = ps.inconclusive("win.powershell.execution_policy")
    if inc:
        results["win.powershell.execution_policy"] = inc
    else:
        policies = ps.get("effective_policy") or ps.get("execution_policy")
        eff = str(policies).lower() if policies else "restricted"
        results["win.powershell.execution_policy"] = (
            verdict(
                "win.powershell.execution_policy",
                CheckStatus.WARNING,
                observed=f"Effective execution policy is {policies}",
                evidence={"policy": policies},
            )
            if eff == "unrestricted" or eff == "bypass"
            else verdict(
                "win.powershell.execution_policy",
                CheckStatus.PASS,
                observed=f"Effective execution policy is {policies}",
                evidence={"policy": policies},
            )
        )
    lock = Section(raw, "screen_lock")
    inc = lock.inconclusive("win.screen.lock")
    if inc:
        results["win.screen.lock"] = inc
    else:
        limit = lock.get("inactivity_limit_seconds")
        secure = lock.get("screensaver_is_secure")
        ev = {
            "inactivity_limit_seconds": limit,
            "screensaver_active": lock.get("screensaver_active"),
            "screensaver_is_secure": secure,
        }
        if isinstance(limit, int) and limit > 0:
            results["win.screen.lock"] = verdict(
                "win.screen.lock",
                CheckStatus.PASS,
                observed=f"Device locks after {limit} second(s) of inactivity (policy)",
                evidence=ev,
            )
        elif lock.get("screensaver_active") and secure in (1, "1", True):
            results["win.screen.lock"] = verdict(
                "win.screen.lock",
                CheckStatus.PASS,
                observed="Screen saver with lock is enabled for the current user",
                evidence=ev,
            )
        else:
            results["win.screen.lock"] = verdict(
                "win.screen.lock",
                CheckStatus.WARNING,
                observed="No automatic lock configured (no inactivity limit, screen saver lock off)",
                evidence=ev,
            )


def _eval_guest(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    sec = Section(raw, "guest")
    inc = sec.inconclusive("win.guest.disabled")
    if inc:
        results["win.guest.disabled"] = inc
        return
    enabled = sec.get("enabled")
    results["win.guest.disabled"] = (
        verdict(
            "win.guest.disabled",
            CheckStatus.PASS,
            observed="Guest account is disabled",
            evidence={"guest_enabled": enabled},
        )
        if enabled is False or enabled in (0, "0")
        else verdict(
            "win.guest.disabled",
            CheckStatus.FAIL,
            observed="Guest account is enabled",
            evidence={"guest_enabled": enabled},
        )
        if enabled
        else verdict("win.guest.disabled", CheckStatus.UNKNOWN, observed="Guest account state unknown")
    )


def _eval_device_info(raw: dict[str, Any], results: dict[str, CheckResult]) -> None:
    dev = Section(raw, "device")
    os_sec = Section(raw, "os")
    if not dev.ok and not os_sec.ok:
        results["win.device.information"] = verdict(
            "win.device.information",
            CheckStatus.ERROR,
            observed="Device information unavailable",
            error="no data",
        )
        return
    hypervisor = dev.get("hypervisor_present")
    results["win.device.information"] = verdict(
        "win.device.information",
        CheckStatus.PASS if hypervisor is not True else CheckStatus.WARNING,
        observed=f"{dev.get('manufacturer', '')} {dev.get('model', '')}; {os_sec.get('caption', '')}; "
        + ("virtual machine" if hypervisor else "physical device"),
        evidence={
            **{k: dev.get(k) for k in ("manufacturer", "model", "domain_joined", "hypervisor_present")},
            "os": os_sec.get("caption"),
            "build": os_sec.get("build_number"),
        },
        message="Running inside a virtual machine may affect hardware-based protections (Secure Boot, BitLocker, VBS)."
        if hypervisor
        else "",
    )


# ------------------------------------------------------------------------ main


def evaluate(raw: dict[str, Any], *, now: datetime | None = None) -> list[CheckResult]:
    """Turn one collector payload into one :class:`CheckResult` per Windows check."""
    now = now or datetime.now(UTC)
    today = now.date()
    if not isinstance(raw, dict):  # defensive: callers may pass unvalidated JSON
        raise ValueError("collector payload must be a JSON object")
    if raw.get("collector_version") != COLLECTOR_VERSION:
        msg = f"unsupported collector version {raw.get('collector_version')!r}"
        raise ValueError(msg)
    results: dict[str, CheckResult] = {}
    _eval_os(raw, results, today)
    _eval_updates(raw, results, now)
    _eval_defender(raw, results, now)
    _eval_firewall(raw, results)
    _eval_secure_boot(raw, results)
    _eval_bitlocker(raw, results)
    _eval_uac(raw, results)
    _eval_rdp(raw, results)
    _eval_smb(raw, results)
    _eval_network(raw, results)
    _eval_services(raw, results)
    _eval_hardening(raw, results)
    _eval_guest(raw, results)
    _eval_device_info(raw, results)
    order = [c.id for c in checks_for_scanner("windows")]
    for cid in order:
        results.setdefault(cid, verdict(cid, CheckStatus.ERROR, message="check did not run", error="did not run"))
    return [results[c] for c in order]


__all__ = ["COLLECTOR_VERSION", "WINDOWS_EOL", "evaluate"]
