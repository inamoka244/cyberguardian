<#
.SYNOPSIS
  CyberGuardian read-only Windows security collector.

.DESCRIPTION
  Collects security configuration from a Windows device using documented PowerShell
  cmdlets, WMI/CIM classes and registry reads. The script NEVER changes any system
  setting: it contains no Set-, New-, Remove-, Disable-, Enable-, Stop- or Start- commands.

  Output: one JSON object between the sentinel lines __CG_JSON_START__ / __CG_JSON_END__.
  Every section is independent; a failing section reports {"error": "..."} instead of
  aborting the whole collection.

.NOTES
  Compatible with Windows PowerShell 5.1 (built into Windows 10/11) and PowerShell 7+.
  Some sections need an elevated prompt; they report a permission error otherwise and
  the server marks the related checks as ERROR (not as findings).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$ProgressPreference = 'SilentlyContinue'

function Get-RegValue {
    param([string]$Path, [string]$Name, $Default = $null)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch { return $Default }
}

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Invoke-Section {
    param([string]$Name, [scriptblock]$Body)
    try {
        $ErrorActionPreference = 'Stop'
        $result = & $Body
        if ($null -eq $result) { return @{ } }
        return $result
    } catch {
        $msg = $_.Exception.Message
        $isNotSupported = $msg -match 'not supported|not applicable|cannot be run on this platform|is not available'
        if ($isNotSupported) {
            return @{ not_supported = $true; reason = $msg }
        }
        return @{ error = $msg }
    }
}

$isAdmin = Test-IsAdmin
$sections = [ordered]@{}

# ------------------------------------------------------------------ OS / device
$sections['os'] = Invoke-Section 'os' {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $ubr = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
    return @{
        caption                = [string]$os.Caption
        version                = [string]$os.Version
        build_number           = [string]$os.BuildNumber
        display_version        = [string]$cv.DisplayVersion
        release_id             = [string]$cv.ReleaseId
        edition_id             = [string]$cv.EditionID
        product_name           = [string]$cv.ProductName
        architecture           = [string]$os.OSArchitecture
        install_date           = $(if ($os.InstallDate) { $os.InstallDate.ToUniversalTime().ToString('o') } else { $null })
        update_build_revision  = $ubr
    }
}

$sections['device'] = Invoke-Section 'device' {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    return @{
        hostname           = [string]$env:COMPUTERNAME
        manufacturer       = [string]$cs.Manufacturer
        model              = [string]$cs.Model
        domain_joined      = [bool]$cs.PartOfDomain
        hypervisor_present = [bool]$cs.HypervisorPresent
        total_memory_gb    = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    }
}

# -------------------------------------------------------------------- Defender
$sections['defender'] = Invoke-Section 'defender' {
    $d = Get-MpComputerStatus -ErrorAction Stop
    return @{
        antivirus_enabled              = [bool]$d.AntivirusEnabled
        real_time_protection_enabled   = [bool]$d.RealTimeProtectionEnabled
        behavior_monitor_enabled       = [bool]$d.BehaviorMonitorEnabled
        on_access_protection_enabled   = [bool]$d.OnAccessProtectionEnabled
        ioav_protection_enabled        = [bool]$d.IoavProtectionEnabled
        is_tamper_protected            = [bool]$d.IsTamperProtected
        am_service_enabled             = [bool]$d.AMServiceEnabled
        signature_last_updated         = $(if ($d.AntivirusSignatureLastUpdated) { ([datetime]$d.AntivirusSignatureLastUpdated).ToUniversalTime().ToString('o') } else { $null })
        signature_version              = [string]$d.AntivirusSignatureVersion
        engine_version                 = [string]$d.AMEngineVersion
        maps_reporting                 = $d.MAPSReporting
    }
}

$sections['security_center'] = Invoke-Section 'security_center' {
    $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
        @{ name = [string]$_.displayName; product_state = [int]$_.productState; path = [string]$_.pathToSignedProductExe }
    })
    return @{ products = $products }
}

# -------------------------------------------------------------------- Firewall
$sections['firewall'] = Invoke-Section 'firewall' {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        @{ name = [string]$_.Name; enabled = [bool]$_.Enabled; default_inbound_action = [string]$_.DefaultInboundAction; default_outbound_action = [string]$_.DefaultOutboundAction }
    })
    return @{ profiles = $profiles }
}

# ------------------------------------------------------------------ Secure Boot
$sections['secure_boot'] = Invoke-Section 'secure_boot' {
    $reg = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    $confirm = $null
    if ($isAdmin) {
        try { $confirm = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $confirm = $null }
    }
    $value = if ($null -ne $reg) { [bool]$reg } else { $confirm }
    return @{ uefi_secure_boot_enabled = $value; confirm_secure_boot = $confirm }
}

# -------------------------------------------------------------------- BitLocker
$sections['bitlocker'] = Invoke-Section 'bitlocker' {
    $volumes = @()
    if ($isAdmin) {
        try {
            $volumes = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
                @{ mount_point = [string]$_.MountPoint; volume_status = [string]$_.VolumeStatus; protection_status = [string]$_.ProtectionStatus; encryption_percentage = [int]$_.EncryptionPercentage; encryption_method = [string]$_.EncryptionMethod; lock_status = [string]$_.LockStatus }
            })
        } catch { }
    }
    $shell = $null
    try {
        $shellApp = New-Object -ComObject Shell.Application
        $drive = $shellApp.NameSpace('C:')
        $shell = $drive.Self.ExtendedProperty('System.Volume.BitLockerProtection')
    } catch { }
    if ($volumes.Count -eq 0 -and $null -eq $shell) {
        if (-not $isAdmin) { throw 'BitLocker status requires administrator rights (or the Shell property was unavailable).' }
        throw 'BitLocker status is unavailable on this system.'
    }
    return @{ volumes = $volumes; shell_property = $shell }
}

# ------------------------------------------------------------------------- UAC
$sections['uac'] = Invoke-Section 'uac' {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    return @{
        enable_lua                  = Get-RegValue $p 'EnableLUA'
        consent_prompt_behavior_admin = Get-RegValue $p 'ConsentPromptBehaviorAdmin'
        prompt_on_secure_desktop    = Get-RegValue $p 'PromptOnSecureDesktop'
        filter_administrator_token  = Get-RegValue $p 'FilterAdministratorToken'
    }
}

# ------------------------------------------------------------------------- RDP
$sections['rdp'] = Invoke-Section 'rdp' {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpTcp = "$ts\WinStations\RDP-Tcp"
    return @{
        f_deny_ts_connections = Get-RegValue $ts 'fDenyTSConnections'
        user_authentication  = Get-RegValue $rdpTcp 'UserAuthentication'
        security_layer       = Get-RegValue $rdpTcp 'SecurityLayer'
        port_number          = Get-RegValue $rdpTcp 'PortNumber'
    }
}

# --------------------------------------------------------------------- Updates
$sections['updates'] = Invoke-Section 'updates' {
    $last = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install' 'LastSuccessTime'
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $svc = (Get-Service -Name wuauserv -ErrorAction Stop).Status.ToString()
    return @{
        last_install_time = $last
        au_options        = Get-RegValue $au 'AUOptions'
        no_auto_update    = Get-RegValue $au 'NoAutoUpdate'
        wuauserv_status   = $svc
        pending_updates   = $null
    }
}

# ------------------------------------------------------------------------- SMB
$sections['smb'] = Invoke-Section 'smb' {
    $smb1 = $null
    $feature = $null
    $signing = $null
    if ($isAdmin) {
        try { $smb1 = -not [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
        try { $feature = [string](Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State } catch { }
    }
    try { $signing = [bool](Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature } catch { }
    if ($null -eq $smb1 -and $null -eq $feature -and $null -eq $signing) { throw 'SMB configuration requires administrator rights.' }
    return @{ smb1_enabled = $smb1; smb1_feature_state = $feature; client_require_security_signature = $signing }
}

# ---------------------------------------------------------------------- Network
$sections['network'] = Invoke-Section 'network' {
    $profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
        @{ name = [string]$_.Name; network_category = [string]$_.NetworkCategory; ipv4_connectivity = [string]$_.IPv4Connectivity }
    })
    $llmnr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DNS' 'EnableLLMNR'
    return @{ llmnr_policy = $llmnr; connection_profiles = $profiles }
}

# -------------------------------------------------------------------- Services
$sections['services'] = Invoke-Section 'services' {
    $spooler = Get-Service -Name Spooler -ErrorAction Stop
    $start = $null
    try { $start = [string](Get-CimInstance Win32_Service -Filter "Name='Spooler'" -ErrorAction Stop).StartMode } catch { }
    return @{ spooler_status = $spooler.Status.ToString(); spooler_start_type = $start }
}

# ------------------------------------------------------------------- Hardening
$sections['lsa'] = Invoke-Section 'lsa' { return @{ run_as_ppl = (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') } }

$sections['credential_guard'] = Invoke-Section 'credential_guard' {
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
    $edition = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'EditionID')
    return @{ security_services_running = @($dg.SecurityServicesRunning); virtualization_security_status = $dg.VirtualizationBasedSecurityStatus; edition_is_home = ($edition -match 'Core') }
}

$sections['hvci'] = Invoke-Section 'hvci' { return @{ memory_integrity_enabled = (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled') } }

$sections['autologin'] = Invoke-Section 'autologin' {
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $pw = Get-RegValue $wl 'DefaultPassword'
    return @{ auto_admin_logon = (Get-RegValue $wl 'AutoAdminLogon'); default_password_present = (-not [string]::IsNullOrEmpty([string]$pw)); default_username_present = (-not [string]::IsNullOrEmpty([string](Get-RegValue $wl 'DefaultUserName'))) }
}

$sections['autorun'] = Invoke-Section 'autorun' { return @{ no_drive_type_auto_run = (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') } }

$sections['guest'] = Invoke-Section 'guest' {
    $g = Get-LocalUser -Name Guest -ErrorAction Stop
    return @{ enabled = [bool]$g.Enabled }
}

$sections['smartscreen'] = Invoke-Section 'smartscreen' {
    $v = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    $apps = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenForApps'
    $enabled = if ($null -ne $v) { ($v -ne 'Off') } elseif ($null -ne $apps) { [bool]$apps } else { $null }
    return @{ enabled = $enabled; smart_screen_enabled = $v; smart_screen_for_apps = $apps }
}

$sections['powershell'] = Invoke-Section 'powershell' { return @{ effective_policy = [string](Get-ExecutionPolicy -ErrorAction Stop) } }

$sections['screen_lock'] = Invoke-Section 'screen_lock' {
    $limit = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    $active = Get-RegValue 'HKCU:\Control Panel\Desktop' 'ScreenSaveActive'
    $secure = Get-RegValue 'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure'
    $timeout = Get-RegValue 'HKCU:\Control Panel\Desktop' 'ScreenSaveTimeOut'
    return @{ inactivity_limit_seconds = $limit; screensaver_active = $active; screensaver_is_secure = $secure; screensaver_timeout_seconds = $timeout }
}

# ----------------------------------------------------------------------- output
$payload = [ordered]@{
    collector_version = 1
    admin             = $isAdmin
    collected_at      = (Get-Date).ToUniversalTime().ToString('o')
    hostname          = [string]$env:COMPUTERNAME
    sections          = $sections
}

$json = $payload | ConvertTo-Json -Depth 8 -Compress
Write-Output '__CG_JSON_START__'
Write-Output $json
Write-Output '__CG_JSON_END__'
