"""Windows device security checks.

Collection happens in ``apps/agent/src/cyberguardian_agent/resources/collect.ps1``
(read-only PowerShell/WMI/registry queries). Evaluation happens in
:mod:`cyberguardian.collectors.evaluate` and is unit-tested on every platform
with recorded fixture payloads.
"""

from __future__ import annotations

from cyberguardian.contracts.checks import CheckRef
from cyberguardian.contracts.enums import Severity
from cyberguardian.rules._build import make

S = Severity
MS = "https://learn.microsoft.com"

CHECKS: list[CheckRef] = [
    make(
        "win.os.supported",
        "windows",
        "Windows version is still serviced",
        "updates",
        S.CRITICAL,
        "Devices running a Windows version that has reached end of servicing no longer receive security "
        "updates. Dates are taken from the Microsoft lifecycle for Home and Pro editions.",
        "Upgrade to a supported Windows release using Windows Update or the Installation Assistant.",
        references=[
            f"{MS}/en-us/lifecycle/products/windows-11-home-and-pro",
            f"{MS}/en-us/windows/release-health/",
        ],
        tags=["updates", "lifecycle"],
    ),
    make(
        "win.updates.last_install",
        "windows",
        "Recent security updates installed",
        "updates",
        S.HIGH,
        "The most recent successful update installation should be recent; a device that has not installed "
        "updates for months is missing security patches.",
        "Run Windows Update, install all pending updates and restart the device. Check for update errors "
        "in Settings → Windows Update.",
        warning_severity=S.MEDIUM,
        references=[f"{MS}/en-us/windows/deployment/update/"],
        tags=["updates"],
    ),
    make(
        "win.updates.automatic",
        "windows",
        "Automatic updates are enabled",
        "updates",
        S.MEDIUM,
        "Automatic updates should not be disabled by policy.",
        "Set Configure Automatic Updates (Group Policy: Computer Configuration → Administrative Templates → "
        "Windows Components → Windows Update) to Enabled.",
        warning_severity=S.LOW,
        references=[f"{MS}/en-us/windows/deployment/update/waas-wu-settings"],
        tags=["updates", "policy"],
    ),
    make(
        "win.defender.antivirus_enabled",
        "windows",
        "Antivirus protection is enabled",
        "malware_protection",
        S.CRITICAL,
        "Microsoft Defender Antivirus (or a registered third-party antivirus) must be enabled.",
        "Enable Microsoft Defender Antivirus (Windows Security → Virus & threat protection → Manage "
        "settings) or install and enable a third-party antivirus.",
        references=[f"{MS}/en-us/microsoft-365/security/defender-endpoint/microsoft-defender-antivirus-windows"],
        tags=["defender"],
    ),
    make(
        "win.defender.realtime_protection",
        "windows",
        "Real-time protection is on",
        "malware_protection",
        S.CRITICAL,
        "Real-time protection scans files and processes as they are accessed; without it malware is only "
        "detected during scheduled scans.",
        "Turn on Real-time protection in Windows Security → Virus & threat protection → Manage settings. "
        "If your organisation manages the device, contact your administrator.",
        action_id="win.enable_defender_realtime",
        references=[
            f"{MS}/en-us/microsoft-365/security/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus"
        ],
        tags=["defender"],
    ),
    make(
        "win.defender.signatures_updated",
        "windows",
        "Antivirus definitions are up to date",
        "malware_protection",
        S.HIGH,
        "Security intelligence older than a week means recent malware is not detected.",
        "Run Windows Update and update security intelligence in Windows Security → Virus & threat "
        "protection → Protection updates.",
        warning_severity=S.MEDIUM,
        references=[
            f"{MS}/en-us/microsoft-365/security/defender-endpoint/manage-updates-baselines-microsoft-defender-antivirus"
        ],
        tags=["defender"],
    ),
    make(
        "win.defender.tamper_protection",
        "windows",
        "Tamper protection is on",
        "malware_protection",
        S.MEDIUM,
        "Tamper protection prevents applications (including malware) from disabling Defender settings.",
        "Enable Tamper protection in Windows Security → Virus & threat protection → Manage settings.",
        warning_severity=S.LOW,
        references=[
            f"{MS}/en-us/microsoft-365/security/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection"
        ],
        tags=["defender"],
    ),
    make(
        "win.defender.cloud_protection",
        "windows",
        "Cloud-delivered protection is on",
        "malware_protection",
        S.LOW,
        "Cloud protection and automatic sample submission improve detection of new threats.",
        "Enable Cloud-delivered protection and Automatic sample submission in Windows Security.",
        warning_severity=S.INFORMATIONAL,
        references=[
            f"{MS}/en-us/microsoft-365/security/defender-endpoint/cloud-protection-microsoft-defender-antivirus"
        ],
        tags=["defender"],
    ),
    make(
        "win.firewall.enabled",
        "windows",
        "Windows Firewall is enabled for all profiles",
        "network",
        S.CRITICAL,
        "All firewall profiles (Domain, Private, Public) must be enabled. The profile for the active "
        "network protects the device; disabled profiles leave it open when the network category changes.",
        "Turn on Microsoft Defender Firewall for every profile (Windows Security → Firewall & network "
        "protection → Manage settings, or `Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True`).",
        action_id="win.enable_firewall_profiles",
        references=[f"{MS}/en-us/windows/security/operating-system-security/network-security/windows-firewall/"],
        tags=["firewall"],
    ),
    make(
        "win.firewall.default_inbound",
        "windows",
        "Firewall blocks unsolicited inbound connections",
        "network",
        S.MEDIUM,
        "The default inbound action must be Block. Allowing unsolicited inbound traffic exposes every "
        "listening service to the network.",
        "Set the default inbound action to Block: "
        "`Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block`.",
        warning_severity=S.LOW,
        references=[f"{MS}/en-us/powershell/module/netsecurity/set-netfirewallprofile"],
        tags=["firewall"],
    ),
    make(
        "win.secure_boot.enabled",
        "windows",
        "Secure Boot is enabled",
        "boot",
        S.HIGH,
        "Secure Boot ensures only trusted boot loaders and drivers run, blocking bootkits and rootkits. "
        "Not available on legacy BIOS systems or some virtual machines.",
        "Enable Secure Boot in the UEFI firmware settings (requires a UEFI/GPT installation).",
        warning_severity=S.LOW,
        references=[f"{MS}/en-us/windows/security/operating-system-security/secure-the-windows-boot-process"],
        tags=["boot", "firmware"],
    ),
    make(
        "win.bitlocker.os_volume",
        "windows",
        "Operating system drive is encrypted",
        "encryption",
        S.CRITICAL,
        "BitLocker (or device encryption on Home editions) protects data at rest if the device is lost or stolen.",
        "Turn on BitLocker (Control Panel → System and Security → BitLocker Drive Encryption) or "
        "Settings → Privacy & security → Device encryption. Back up the recovery key.",
        references=[f"{MS}/en-us/windows/security/operating-system-security/data-protection/bitlocker/"],
        tags=["bitlocker"],
    ),
    make(
        "win.uac.enabled",
        "windows",
        "User Account Control is enabled",
        "access_control",
        S.HIGH,
        "UAC limits the privileges of administrator accounts until the user explicitly elevates, reducing "
        "the impact of malware and unintended changes.",
        "Set `EnableLUA = 1` under `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System` and restart.",
        action_id="win.enable_uac",
        references=[
            f"{MS}/en-us/windows/security/identity-protection/user-account-control/user-account-control-overview"
        ],
        tags=["uac", "policy"],
    ),
    make(
        "win.uac.admin_prompt",
        "windows",
        "UAC prompts administrators before elevating",
        "access_control",
        S.MEDIUM,
        "When `ConsentPromptBehaviorAdmin = 0`, administrators elevate silently and UAC loses most of its "
        "protective value.",
        "Set `ConsentPromptBehaviorAdmin = 5` (prompt for consent for non-Windows binaries) or `2` and keep "
        "`PromptOnSecureDesktop = 1`.",
        warning_severity=S.LOW,
        references=[
            f"{MS}/en-us/windows/security/identity-protection/user-account-control/user-account-control-group-policy-and-registry-key-reference"
        ],
        tags=["uac", "policy"],
    ),
    make(
        "win.rdp.network_level_auth",
        "windows",
        "Remote Desktop requires Network Level Authentication",
        "access_control",
        S.HIGH,
        "If Remote Desktop is enabled it must require NLA, which authenticates the user before a session "
        "is created and blocks pre-authentication exploits.",
        "Set `UserAuthentication = 1` under "
        "`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp` or enable "
        '"Require user authentication for remote connections" in System Properties.',
        action_id="win.enable_rdp_nla",
        references=[f"{MS}/en-us/windows-server/remote/remote-desktop-services/clients/network-level-authentication"],
        tags=["rdp"],
    ),
    make(
        "win.rdp.exposure",
        "windows",
        "Remote Desktop exposure",
        "access_control",
        S.LOW,
        "Remote Desktop is enabled on this device. Only needed if you connect to it remotely; on a public "
        "network it increases exposure.",
        "Disable Remote Desktop if you do not use it (Settings → System → Remote desktop). Keep the device "
        "on a private network profile and never forward port 3389 from the internet.",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MS}/en-us/windows-server/remote/remote-desktop-services/remote-desktop-services-overview"],
        tags=["rdp"],
    ),
    make(
        "win.smb.v1_disabled",
        "windows",
        "SMBv1 is disabled",
        "network",
        S.HIGH,
        "SMB version 1 is legacy and unauthenticated-by-design; it is exploited by worms such as WannaCry "
        "and NotPetya.",
        "Disable SMBv1: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` (Windows 10/11) "
        'or turn off "SMB 1.0/CIFS File Sharing Support" in Windows Features.',
        action_id="win.disable_smb1",
        references=[
            f"{MS}/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"
        ],
        tags=["smb"],
    ),
    make(
        "win.smb.signing_required",
        "windows",
        "SMB signing is required",
        "network",
        S.LOW,
        "SMB signing prevents man-in-the-middle tampering with file-share traffic (NTLM relay attacks).",
        "Set `Set-SmbClientConfiguration -RequireSecuritySignature $true` (requires confirmation) or enable "
        'the "Microsoft network client: Digitally sign communications (always)" policy.',
        warning_severity=S.INFORMATIONAL,
        references=[f"{MS}/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing"],
        tags=["smb"],
    ),
    make(
        "win.network.llmnr_disabled",
        "windows",
        "LLMNR is disabled",
        "network",
        S.MEDIUM,
        "Link-Local Multicast Name Resolution can be abused for name-resolution poisoning and credential "
        "relay on local networks.",
        "Disable LLMNR via Group Policy: Computer Configuration → Administrative Templates → Network → "
        "DNS Client → Turn off multicast name resolution.",
        warning_severity=S.LOW,
        references=[
            "https://cheatsheetseries.owasp.org/cheatsheets/LLMNR_Poisoning_and_Credential_Access_Cheat_Sheet.html"
        ],
        tags=["network"],
    ),
    make(
        "win.services.print_spooler",
        "windows",
        "Print Spooler service",
        "services",
        S.MEDIUM,
        "The Print Spooler service has a history of remote-code-execution vulnerabilities "
        "(PrintNightmare). It should be stopped on devices that do not print.",
        "If the device does not print, stop and disable the Print Spooler service "
        "(`Stop-Service Spooler; Set-Service Spooler -StartupType Disabled`).",
        warning_severity=S.LOW,
        references=[f"{MS}/en-us/troubleshoot/windows-server/printing/print-nightmare-vulnerability-mitigation"],
        tags=["services"],
    ),
    make(
        "win.lsa.protection",
        "windows",
        "LSA protection is enabled",
        "hardening",
        S.MEDIUM,
        "LSA protection runs the Local Security Authority in a protected process, blocking credential "
        "theft tools from reading secrets such as cached credentials.",
        "Enable LSA protection: set `RunAsPPL = 1` (DWORD) under "
        "`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa` and restart.",
        warning_severity=S.LOW,
        references=[
            f"{MS}/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection"
        ],
        tags=["lsa"],
    ),
    make(
        "win.credential_guard",
        "windows",
        "Credential Guard",
        "hardening",
        S.LOW,
        "Credential Guard isolates credentials using virtualization-based security. It is enabled by "
        "default on recent Enterprise and Education editions, but is not available on Windows Home.",
        "On Enterprise/Education devices enable Credential Guard via Group Policy "
        "(Computer Configuration → Administrative Templates → System → Device Guard → Turn On Virtualization "
        "Based Security). Not available on Home editions.",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MS}/en-us/windows/security/identity-protection/credential-guard/"],
        tags=["credential_guard"],
    ),
    make(
        "win.hvci.memory_integrity",
        "windows",
        "Memory integrity (HVCI) is on",
        "hardening",
        S.LOW,
        "Memory integrity uses hardware virtualisation to protect kernel code from malicious injection.",
        "Enable Memory integrity in Windows Security → Device security → Core isolation details "
        "(requires compatible drivers).",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MS}/en-us/windows/security/test-baselines/hardware-enforced-stack-protection"],
        tags=["hvci"],
    ),
    make(
        "win.autologon.disabled",
        "windows",
        "Automatic logon is disabled",
        "access_control",
        S.CRITICAL,
        "Automatic logon stores the password in the registry (reversibly encrypted) and lets anyone who "
        "turns on the device use the account.",
        "Remove `DefaultPassword` and set `AutoAdminLogon = 0` under "
        "`HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon`.",
        references=["https://support.microsoft.com/en-us/topic/how-to-turn-on-automatic-logon-in-windows"],
        tags=["autologon"],
    ),
    make(
        "win.autorun.disabled",
        "windows",
        "AutoRun / AutoPlay is disabled",
        "hardening",
        S.MEDIUM,
        "AutoRun can launch malware from removable drives as soon as they are inserted.",
        "Set `NoDriveTypeAutoRun = 255` under "
        "`HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer` and disable AutoPlay "
        "in Settings → Bluetooth & devices → AutoPlay.",
        warning_severity=S.LOW,
        references=[f"{MS}/en-us/troubleshoot/windows-client/shell-experience/autoplay-policy-change"],
        tags=["autorun"],
    ),
    make(
        "win.guest.disabled",
        "windows",
        "Guest account is disabled",
        "access_control",
        S.HIGH,
        "The built-in Guest account allows password-less access and must remain disabled.",
        "Run `Disable-LocalUser -Name Guest` (or `net user Guest /active:no` in an elevated prompt).",
        references=[
            f"{MS}/en-us/windows/security/identity-protection/user-account-control/user-account-control-overview"
        ],
        tags=["accounts"],
    ),
    make(
        "win.smartscreen.enabled",
        "windows",
        "Microsoft Defender SmartScreen is on",
        "hardening",
        S.LOW,
        "SmartScreen warns about downloaded files and sites known to distribute malware.",
        "Enable SmartScreen in Windows Security → App & browser control → Reputation-based protection.",
        warning_severity=S.INFORMATIONAL,
        references=[
            f"{MS}/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen"
        ],
        tags=["smartscreen"],
    ),
    make(
        "win.powershell.execution_policy",
        "windows",
        "PowerShell execution policy is not Unrestricted",
        "hardening",
        S.LOW,
        "An `Unrestricted` execution policy runs any script without prompting. Execution policy is not a "
        "security boundary, but a restrictive policy reduces accidental execution.",
        "Set the execution policy to `RemoteSigned` or `AllSigned` for LocalMachine and CurrentUser.",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MS}/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies"],
        tags=["powershell"],
    ),
    make(
        "win.screen.lock",
        "windows",
        "Screen saver lock is configured",
        "access_control",
        S.MEDIUM,
        "The device should lock automatically after inactivity (screen saver with lock or the "
        '"Interactive logon: Machine inactivity limit" policy).',
        'Set a screen saver with "On resume, display logon screen" or configure the machine inactivity '
        "limit policy (for example 900 seconds).",
        warning_severity=S.LOW,
        references=["https://cheatsheetseries.owasp.org/cheatsheets/Workstation_Security_Cheat_Sheet.html"],
        tags=["session"],
    ),
    make(
        "win.device.information",
        "windows",
        "Device information collected",
        "inventory",
        S.INFORMATIONAL,
        "Device model, operating system, virtualisation status and network profile are recorded for context.",
        "No action required.",
        references=[f"{MS}/en-us/windows/win32/cimwin32prov/win32-operatingsystem"],
        tags=["inventory"],
    ),
]
