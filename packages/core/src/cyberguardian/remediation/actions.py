"""Allow-listed remediation actions.

Every automated action CyberGuardian can perform is defined here, once, as data:
fixed PowerShell snippets for snapshot / apply / verify / rollback. Neither API
clients nor AI models can introduce commands. Rollback commands are built from a
snapshot whose values are validated against strict schemas, so nothing a client
sends can reach a shell.

Server and agent share this registry: the server uses it for previews and policy
decisions, the agent re-validates every task against it before executing anything.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cyberguardian.contracts.checks import RemediationAdvice
from cyberguardian.contracts.enums import CheckStatus, RiskLevel
from cyberguardian.contracts.remediation import ChangePreview, RemediationAction
from cyberguardian.rules import actions_catalog


class SnapshotError(ValueError):
    """The snapshot does not match the action's expected shape."""


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if v in (0, 1):
        return bool(v)
    raise SnapshotError("expected boolean")


def _reg_dword(v: Any) -> int:
    if isinstance(v, bool) or v in (0, 1):
        return int(v)
    raise SnapshotError("expected 0 or 1")


@dataclass(frozen=True)
class ActionSpec:
    meta: RemediationAction
    snapshot_ps: str
    apply_ps: str
    verify_ps: str
    interpret_verify: Callable[[dict[str, Any]], CheckStatus]
    changes: Callable[[dict[str, Any]], list[ChangePreview]]
    build_rollback: Callable[[dict[str, Any]], str]
    desired_state_reached: Callable[[dict[str, Any]], bool]

    @property
    def id(self) -> str:
        return self.meta.id


def _fw_changes(snap: dict[str, Any]) -> list[ChangePreview]:
    out = []
    for p in snap.get("profiles", []):
        if not p.get("enabled"):
            out.append(
                ChangePreview(
                    setting=f"Firewall profile {p.get('name')}",
                    path="Set-NetFirewallProfile",
                    current="Disabled",
                    proposed="Enabled",
                    description="Turn on the firewall for this network profile.",
                )
            )
    return out


def _fw_rollback(snap: dict[str, Any]) -> str:
    parts = []
    profiles = snap.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise SnapshotError("firewall snapshot must list profiles")
    for p in profiles:
        state = "$true" if _bool(p.get("enabled")) else "$false"
        name = str(p.get("name", ""))
        if name not in ("Domain", "Private", "Public"):
            raise SnapshotError("unexpected firewall profile name")
        parts.append(f"Set-NetFirewallProfile -Name '{name}' -Enabled {state};")
    return " ".join(parts) + " Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"


def _fw_verify(out: dict[str, Any]) -> CheckStatus:
    profiles = out.get("profiles") or []
    if not profiles:
        return CheckStatus.ERROR
    return CheckStatus.PASS if all(p.get("enabled") for p in profiles) else CheckStatus.FAIL


def _fw_desired(snap: dict[str, Any]) -> bool:
    return all(p.get("enabled") for p in snap.get("profiles", [])) and bool(snap.get("profiles"))


def _uac_changes(snap: dict[str, Any]) -> list[ChangePreview]:
    return (
        []
        if snap.get("enable_lua") in (1, True)
        else [
            ChangePreview(
                setting="EnableLUA",
                path=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                current="0",
                proposed="1",
                description="Turn User Account Control back on (takes effect after restart).",
            )
        ]
    )


def _uac_rollback(snap: dict[str, Any]) -> str:
    value = _reg_dword(snap.get("enable_lua"))
    return f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value {value} -Type DWord; (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA).EnableLUA"


def _uac_verify(out: dict[str, Any]) -> CheckStatus:
    v = out.get("enable_lua")
    if v is None:
        return CheckStatus.ERROR
    return CheckStatus.PASS if v in (1, True) else CheckStatus.FAIL


def _uac_desired(snap: dict[str, Any]) -> bool:
    return snap.get("enable_lua") in (1, True)


def _nla_changes(snap: dict[str, Any]) -> list[ChangePreview]:
    return (
        []
        if snap.get("user_authentication") in (1, True)
        else [
            ChangePreview(
                setting="UserAuthentication (NLA)",
                path=r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                current="0",
                proposed="1",
                description="Require Network Level Authentication for Remote Desktop connections.",
            )
        ]
    )


def _nla_rollback(snap: dict[str, Any]) -> str:
    value = _reg_dword(snap.get("user_authentication"))
    return f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value {value} -Type DWord; (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication).UserAuthentication"


def _nla_verify(out: dict[str, Any]) -> CheckStatus:
    v = out.get("user_authentication")
    if v is None:
        return CheckStatus.ERROR
    return CheckStatus.PASS if v in (1, True) else CheckStatus.FAIL


def _nla_desired(snap: dict[str, Any]) -> bool:
    return snap.get("user_authentication") in (1, True)


def _smb_changes(snap: dict[str, Any]) -> list[ChangePreview]:
    if snap.get("smb1_enabled") is False:
        return []
    return [
        ChangePreview(
            setting="SMB 1.0/CIFS server support",
            path="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
            current=str(snap.get("smb1_enabled")),
            proposed="Disabled",
            description="Remove the legacy SMBv1 server feature (takes effect after restart). Legacy devices that require SMBv1 will lose file sharing.",
        )
    ]


def _smb_rollback(snap: dict[str, Any]) -> str:
    if _bool(snap.get("smb1_enabled")):
        return (
            "Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null; "
            "Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force; "
            "(Get-SmbServerConfiguration).EnableSMB1Protocol"
        )
    return (
        "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; (Get-SmbServerConfiguration).EnableSMB1Protocol"
    )


def _smb_verify(out: dict[str, Any]) -> CheckStatus:
    v = out.get("smb1_enabled")
    if v is None:
        return CheckStatus.ERROR
    return CheckStatus.PASS if v is False else CheckStatus.FAIL


def _smb_desired(snap: dict[str, Any]) -> bool:
    return snap.get("smb1_enabled") is False


def _rt_changes(snap: dict[str, Any]) -> list[ChangePreview]:
    return (
        []
        if snap.get("real_time_protection_enabled") in (True,)
        else [
            ChangePreview(
                setting="Real-time protection",
                path="Set-MpPreference -DisableRealtimeMonitoring",
                current="Off",
                proposed="On",
                description="Turn on Microsoft Defender real-time protection. Blocked by tamper protection if the change is made by an untrusted process.",
            )
        ]
    )


def _rt_rollback(snap: dict[str, Any]) -> str:
    disable = "$false" if _bool(snap.get("real_time_protection_enabled")) else "$true"
    return f"Set-MpPreference -DisableRealtimeMonitoring {disable}; (Get-MpComputerStatus).RealTimeProtectionEnabled"


def _rt_verify(out: dict[str, Any]) -> CheckStatus:
    v = out.get("real_time_protection_enabled")
    if v is None:
        return CheckStatus.ERROR
    return CheckStatus.PASS if v is True else CheckStatus.FAIL


def _rt_desired(snap: dict[str, Any]) -> bool:
    return snap.get("real_time_protection_enabled") is True


_SNAP_FW = "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"
_APPLY_FW = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True; Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"
_SNAP_UAC = "$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; $v=(Get-ItemProperty -Path $p -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA; if ($null -eq $v) { $v = 1 }; @{enable_lua=[int]$v} | ConvertTo-Json -Compress"
_APPLY_UAC = (
    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1 -Type DWord; "
    + _SNAP_UAC
)
_SNAP_NLA = "$p='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'; $v=(Get-ItemProperty -Path $p -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication; if ($null -eq $v) { $v = 1 }; @{user_authentication=[int]$v} | ConvertTo-Json -Compress"
_APPLY_NLA = (
    "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1 -Type DWord; "
    + _SNAP_NLA
)
_SNAP_SMB = "$e=$null; try { $e=-not [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}; @{smb1_enabled=$e} | ConvertTo-Json -Compress"
_APPLY_SMB = (
    "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop; "
    + _SNAP_SMB
)
_SNAP_RT = "@{real_time_protection_enabled=[bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled} | ConvertTo-Json -Compress"
_APPLY_RT = "Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop; " + _SNAP_RT


def _meta(advice: RemediationAdvice, **kw: Any) -> RemediationAction:
    kw.pop("rollback_available", None)
    return RemediationAction(
        id=advice.action_id or "",
        title=kw["title"],
        description=kw["description"],
        category=kw["category"],
        preconditions=kw["preconditions"],
        expected_impact=kw["expected_impact"],
        risk=kw["risk"],
        execution_summary=kw["execution_summary"],
        verification_check_id=kw["verification_check_id"],
        rollback_available=True,  # every registered action implements and tests rollback
        rollback_summary=kw["rollback_summary"],
        requires_reboot=kw.get("requires_reboot", False),
        related_check_ids=kw["related_check_ids"],
        references=kw.get("references", []),
    )


def _build_registry() -> dict[str, ActionSpec]:
    adv = actions_catalog()
    specs: list[ActionSpec] = [
        ActionSpec(
            meta=_meta(
                adv["win.enable_firewall_profiles"],
                title="Enable Windows Firewall for all profiles",
                description="Turns on Microsoft Defender Firewall for the Domain, Private and Public profiles. No existing firewall rules are changed.",
                category="network",
                preconditions=[
                    "At least one firewall profile is disabled",
                    "Agent runs as administrator",
                ],
                expected_impact="Inbound and outbound traffic is filtered by the existing rule set. Devices or apps that relied on the firewall being off may stop receiving unsolicited connections.",
                risk=RiskLevel.LOW,
                execution_summary="Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
                verification_check_id="win.firewall.enabled",
                rollback_summary="Restores each profile's previous Enabled state from the snapshot taken before the change.",
                related_check_ids=["win.firewall.enabled"],
                references=["https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile"],
            ),
            snapshot_ps=_SNAP_FW,
            apply_ps=_APPLY_FW,
            verify_ps=_SNAP_FW,
            interpret_verify=_fw_verify,
            changes=_fw_changes,
            build_rollback=_fw_rollback,
            desired_state_reached=_fw_desired,
        ),
        ActionSpec(
            meta=_meta(
                adv["win.enable_uac"],
                title="Enable User Account Control",
                description="Sets EnableLUA=1 so that administrators are prompted before programs run with elevated rights.",
                category="access_control",
                preconditions=["EnableLUA is 0 (UAC disabled)", "Agent runs as administrator"],
                expected_impact="Programs that assumed silent elevation will start showing UAC prompts. Takes effect after a restart.",
                risk=RiskLevel.LOW,
                execution_summary="Set-ItemProperty HKLM\\...\\Policies\\System EnableLUA = 1",
                verification_check_id="win.uac.enabled",
                rollback_summary="Restores the previous EnableLUA value.",
                requires_reboot=True,
                related_check_ids=["win.uac.enabled"],
                references=[
                    "https://learn.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-group-policy-and-registry-key-reference"
                ],
            ),
            snapshot_ps=_SNAP_UAC,
            apply_ps=_APPLY_UAC,
            verify_ps=_SNAP_UAC,
            interpret_verify=_uac_verify,
            changes=_uac_changes,
            build_rollback=_uac_rollback,
            desired_state_reached=_uac_desired,
        ),
        ActionSpec(
            meta=_meta(
                adv["win.enable_rdp_nla"],
                title="Require Network Level Authentication for Remote Desktop",
                description="Sets UserAuthentication=1 so Remote Desktop sessions authenticate before a session is created.",
                category="access_control",
                preconditions=[
                    "Remote Desktop is enabled",
                    "UserAuthentication is 0 (NLA not required)",
                    "Agent runs as administrator",
                ],
                expected_impact="RDP clients that do not support NLA (very old clients) can no longer connect.",
                risk=RiskLevel.LOW,
                execution_summary="Set-ItemProperty ...\\RDP-Tcp UserAuthentication = 1",
                verification_check_id="win.rdp.network_level_auth",
                rollback_summary="Restores the previous UserAuthentication value.",
                related_check_ids=["win.rdp.network_level_auth"],
                references=[
                    "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/network-level-authentication"
                ],
            ),
            snapshot_ps=_SNAP_NLA,
            apply_ps=_APPLY_NLA,
            verify_ps=_SNAP_NLA,
            interpret_verify=_nla_verify,
            changes=_nla_changes,
            build_rollback=_nla_rollback,
            desired_state_reached=_nla_desired,
        ),
        ActionSpec(
            meta=_meta(
                adv["win.disable_smb1"],
                title="Disable SMB version 1 on the server",
                description="Removes the SMB1Protocol optional feature and disables SMBv1 in the server configuration.",
                category="network",
                preconditions=["SMBv1 is enabled on the server", "Agent runs as administrator"],
                expected_impact="Legacy devices (old NAS, printers, Windows XP/2003) that only speak SMBv1 lose file sharing. Takes effect after a restart.",
                risk=RiskLevel.MEDIUM,
                execution_summary="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; Set-SmbServerConfiguration -EnableSMB1Protocol $false",
                verification_check_id="win.smb.v1_disabled",
                rollback_summary="Re-enables the SMB1Protocol feature and the server setting from the snapshot.",
                requires_reboot=True,
                related_check_ids=["win.smb.v1_disabled"],
                references=[
                    "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"
                ],
            ),
            snapshot_ps=_SNAP_SMB,
            apply_ps=_APPLY_SMB,
            verify_ps=_SNAP_SMB,
            interpret_verify=_smb_verify,
            changes=_smb_changes,
            build_rollback=_smb_rollback,
            desired_state_reached=_smb_desired,
        ),
        ActionSpec(
            meta=_meta(
                adv["win.enable_defender_realtime"],
                title="Turn on Microsoft Defender real-time protection",
                description="Clears the DisableRealtimeMonitoring preference so Defender scans files and processes as they are accessed.",
                category="malware_protection",
                preconditions=[
                    "Microsoft Defender Antivirus is the active antivirus",
                    "Real-time protection is off",
                    "Agent runs as administrator",
                ],
                expected_impact="Slight I/O overhead from on-access scanning. If tamper protection is on and the agent is not trusted, Windows will refuse the change and the job fails safely.",
                risk=RiskLevel.LOW,
                execution_summary="Set-MpPreference -DisableRealtimeMonitoring $false",
                verification_check_id="win.defender.realtime_protection",
                rollback_summary="Restores the previous real-time protection preference.",
                related_check_ids=["win.defender.realtime_protection"],
                references=["https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference"],
            ),
            snapshot_ps=_SNAP_RT,
            apply_ps=_APPLY_RT,
            verify_ps=_SNAP_RT,
            interpret_verify=_rt_verify,
            changes=_rt_changes,
            build_rollback=_rt_rollback,
            desired_state_reached=_rt_desired,
        ),
    ]
    return {s.id: s for s in specs}


ACTIONS: dict[str, ActionSpec] = _build_registry()


def get_action(action_id: str) -> ActionSpec | None:
    return ACTIONS.get(action_id)


def public_catalog() -> list[RemediationAction]:
    return [ACTIONS[k].meta for k in sorted(ACTIONS)]


def validate_snapshot(action_id: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    """Validate a client-supplied snapshot for *action_id* by building the rollback command."""
    spec = ACTIONS.get(action_id)
    if spec is None:
        msg = "unknown action"
        raise SnapshotError(msg)
    spec.build_rollback(snapshot)
    return snapshot


__all__ = [
    "ACTIONS",
    "ActionSpec",
    "SnapshotError",
    "get_action",
    "public_catalog",
    "validate_snapshot",
]
