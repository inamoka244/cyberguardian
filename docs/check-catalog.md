# Check catalogue

Every check CyberGuardian can run, generated from the rules registry (`python scripts/gen_check_catalog.py`).
Severity is assigned deterministically by the rules engine; it is independent of the confidence column.
Extended checks (website) only run after domain ownership is verified.

Total: **80 checks** · 5 allow-listed remediation actions · scoring policy 1.0.0.

## Website checks (26)

| Check ID | Title | Severity on fail | Category | Extended |
|---|---|---|---|---|
| `web.content.exposed_git` | Exposed Git metadata | high | content | yes |
| `web.content.mixed_content` | Mixed-content references on the home page | medium | content | yes |
| `web.cookies.secure_attributes` | Cookie security attributes | medium | cookies | — |
| `web.disclosure.security_txt` | security.txt disclosure | low | disclosure | — |
| `web.dns.caa` | DNS CAA records | low | dns | — |
| `web.dns.records` | DNS records resolve | high | dns | — |
| `web.email.dkim` | DKIM discovery | medium | email | — |
| `web.email.dmarc` | DMARC record | high | email | — |
| `web.email.spf` | SPF record | high | email | — |
| `web.headers.consistency` | Security headers are consistent across pages | low | headers | yes |
| `web.headers.cross_origin_policies` | Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy | low | headers | — |
| `web.headers.csp` | Content Security Policy (CSP) | high | headers | — |
| `web.headers.frame_protection` | Clickjacking protection (frame-ancestors / X-Frame-Options) | medium | headers | — |
| `web.headers.hsts` | HTTP Strict Transport Security (HSTS) | high | headers | — |
| `web.headers.permissions_policy` | Permissions-Policy | low | headers | — |
| `web.headers.referrer_policy` | Referrer-Policy | low | headers | — |
| `web.headers.server_disclosure` | Server version disclosure | low | headers | — |
| `web.headers.x_content_type_options` | X-Content-Type-Options | low | headers | — |
| `web.https.available` | HTTPS is available | critical | transport | — |
| `web.https.canonical_host` | Canonical host redirect | low | transport | yes |
| `web.https.redirect` | HTTP redirects to HTTPS | high | transport | — |
| `web.tls.certificate_expiry` | TLS certificate expiry window | high | transport | — |
| `web.tls.certificate_key` | TLS certificate key strength | medium | transport | — |
| `web.tls.certificate_valid` | TLS certificate is valid | critical | transport | — |
| `web.tls.chain_order` | TLS certificate chain is complete | medium | transport | yes |
| `web.tls.protocols` | TLS protocol versions | high | transport | — |

## GitHub repository checks (24)

| Check ID | Title | Severity on fail | Category | Extended |
|---|---|---|---|---|
| `gh.actions.excessive_permissions` | Overly broad workflow permissions | medium | actions | — |
| `gh.actions.script_injection` | Expression injection in workflow scripts | high | actions | — |
| `gh.actions.secrets_in_privileged_context` | Secrets exposed to privileged-event workflows | high | actions | — |
| `gh.actions.unpinned_actions` | Third-party actions are not pinned to a commit | low | actions | — |
| `gh.actions.unsafe_checkout` | Unsafe checkout in privileged workflow | critical | actions | — |
| `gh.branch_protection.enforce_admins` | Branch protection: administrators are bound | low | branch_protection | — |
| `gh.branch_protection.required_reviews` | Branch protection: required reviews | high | branch_protection | — |
| `gh.branch_protection.status_checks` | Branch protection: required status checks | medium | branch_protection | — |
| `gh.code.dangerous_functions` | Dangerous deserialisation or dynamic execution | medium | code | — |
| `gh.code.debug_enabled` | Debug mode enabled in committed configuration | medium | code | — |
| `gh.code.hardcoded_credentials` | Hard-coded credentials in source | high | code | — |
| `gh.code.insecure_tls` | TLS verification disabled | high | code | — |
| `gh.code.shell_injection` | Shell command built from variables | high | code | — |
| `gh.code.sql_interpolation` | SQL built with string formatting | high | code | — |
| `gh.code.weak_cryptography` | Weak cryptographic primitives | low | code | — |
| `gh.dependencies.freshness` | Dependency files are actively maintained | low | dependencies | — |
| `gh.dependencies.lockfiles` | Lockfiles are committed | low | dependencies | — |
| `gh.dependencies.manifests` | Dependency manifests are present | informational | dependencies | — |
| `gh.dependencies.vulnerabilities` | Known vulnerabilities in dependencies | high | dependencies | — |
| `gh.repo.codeowners` | CODEOWNERS | low | repository | — |
| `gh.repo.dependabot` | Dependabot configuration | medium | repository | — |
| `gh.repo.secret_scanning` | Secret scanning and push protection | medium | repository | — |
| `gh.repo.security_policy` | Security policy (SECURITY.md) | low | repository | — |
| `gh.secrets.exposed` | Secrets committed to the repository | critical | secrets | — |

## Windows device checks (30)

| Check ID | Title | Severity on fail | Category | Extended |
|---|---|---|---|---|
| `win.autologon.disabled` | Automatic logon is disabled | critical | access_control | — |
| `win.autorun.disabled` | AutoRun / AutoPlay is disabled | medium | hardening | — |
| `win.bitlocker.os_volume` | Operating system drive is encrypted | critical | encryption | — |
| `win.credential_guard` | Credential Guard | low | hardening | — |
| `win.defender.antivirus_enabled` | Antivirus protection is enabled | critical | malware_protection | — |
| `win.defender.cloud_protection` | Cloud-delivered protection is on | low | malware_protection | — |
| `win.defender.realtime_protection` | Real-time protection is on | critical | malware_protection | — |
| `win.defender.signatures_updated` | Antivirus definitions are up to date | high | malware_protection | — |
| `win.defender.tamper_protection` | Tamper protection is on | medium | malware_protection | — |
| `win.device.information` | Device information collected | informational | inventory | — |
| `win.firewall.default_inbound` | Firewall blocks unsolicited inbound connections | medium | network | — |
| `win.firewall.enabled` | Windows Firewall is enabled for all profiles | critical | network | — |
| `win.guest.disabled` | Guest account is disabled | high | access_control | — |
| `win.hvci.memory_integrity` | Memory integrity (HVCI) is on | low | hardening | — |
| `win.lsa.protection` | LSA protection is enabled | medium | hardening | — |
| `win.network.llmnr_disabled` | LLMNR is disabled | medium | network | — |
| `win.os.supported` | Windows version is still serviced | critical | updates | — |
| `win.powershell.execution_policy` | PowerShell execution policy is not Unrestricted | low | hardening | — |
| `win.rdp.exposure` | Remote Desktop exposure | low | access_control | — |
| `win.rdp.network_level_auth` | Remote Desktop requires Network Level Authentication | high | access_control | — |
| `win.screen.lock` | Screen saver lock is configured | medium | access_control | — |
| `win.secure_boot.enabled` | Secure Boot is enabled | high | boot | — |
| `win.services.print_spooler` | Print Spooler service | medium | services | — |
| `win.smartscreen.enabled` | Microsoft Defender SmartScreen is on | low | hardening | — |
| `win.smb.signing_required` | SMB signing is required | low | network | — |
| `win.smb.v1_disabled` | SMBv1 is disabled | high | network | — |
| `win.uac.admin_prompt` | UAC prompts administrators before elevating | medium | access_control | — |
| `win.uac.enabled` | User Account Control is enabled | high | access_control | — |
| `win.updates.automatic` | Automatic updates are enabled | medium | updates | — |
| `win.updates.last_install` | Recent security updates installed | high | updates | — |

## Allow-listed remediation actions

| Action ID | Title | Risk | Admin | Reboot | Rollback | Verifies with |
|---|---|---|---|---|---|---|
| `win.disable_smb1` | Disable SMB version 1 on the server | medium | yes | may | yes | `win.smb.v1_disabled` |
| `win.enable_defender_realtime` | Turn on Microsoft Defender real-time protection | low | yes | no | yes | `win.defender.realtime_protection` |
| `win.enable_firewall_profiles` | Enable Windows Firewall for all profiles | low | yes | no | yes | `win.firewall.enabled` |
| `win.enable_rdp_nla` | Require Network Level Authentication for Remote Desktop | low | yes | no | yes | `win.rdp.network_level_auth` |
| `win.enable_uac` | Enable User Account Control | low | yes | may | yes | `win.uac.enabled` |

Only the actions above can ever be executed. Anything else, including anything suggested by the AI assistant, is denied by policy.
