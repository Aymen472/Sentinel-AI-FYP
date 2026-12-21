# Sentinel-AI Policy Compliance Module: READ-ONLY snapshot of this Windows host's security settings.
# Writes policy-module\data\windows_policy.json, which the policy evaluator uses as evidence, and
# phase-5\docs\evidence\disk_encryption.json, which the Phase 5 audit reads for PR.DS-01, and
# phase-5\docs\evidence\host_maintenance.json (OS servicing, patch age, disk health, screen lock) for ID.RA-01 / A.7.13.
# Recovery passwords and key protectors are never queried or stored.
# Changes nothing on the system: it only reads `net accounts`, Defender status, the USBSTOR driver
# start value, installed hot-fixes and the screen-saver lock settings. Runs without admin rights.
#
# Usage (PowerShell 5.1):
#   powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\collect_windows_policy.ps1
param(
    [string]$OutFile = ""
)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $OutFile) { $OutFile = Join-Path $Root "policy-module\data\windows_policy.json" }
New-Item -ItemType Directory -Force (Split-Path -Parent $OutFile) | Out-Null

function Get-NetAccountsValue([string[]]$Lines, [string]$Label) {
    $line = $Lines | Where-Object { $_ -like "$Label*" } | Select-Object -First 1
    if (-not $line) { return $null }
    return ($line -split ":\s+", 2)[1].Trim()
}
function ConvertTo-IntOrNull($v) {
    $n = 0
    if ($null -ne $v -and [int]::TryParse(($v -replace '[^0-9-]', ''), [ref]$n) -and ($v -match '\d')) { return $n }
    return $null
}

$raw = @(net accounts 2>&1 | ForEach-Object { "$_" })
$acct = [ordered]@{
    source                        = "net accounts (local security policy, effective values)"
    min_password_length           = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Minimum password length")
    max_password_age_days         = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Maximum password age")
    max_password_age_raw          = Get-NetAccountsValue $raw "Maximum password age"
    min_password_age_days         = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Minimum password age")
    password_history              = Get-NetAccountsValue $raw "Length of password history maintained"
    lockout_threshold             = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Lockout threshold")
    lockout_threshold_raw         = Get-NetAccountsValue $raw "Lockout threshold"
    lockout_duration_minutes      = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Lockout duration")
    lockout_window_minutes        = ConvertTo-IntOrNull (Get-NetAccountsValue $raw "Lockout observation window")
    raw_lines                     = $raw | Where-Object { $_ -match ":" }
}

$av = [ordered]@{ source = "Get-MpComputerStatus (Microsoft Defender)"; available = $false }
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $av.available = $true
    $av.antivirus_enabled = [bool]$mp.AntivirusEnabled
    $av.realtime_protection_enabled = [bool]$mp.RealTimeProtectionEnabled
    $av.am_service_enabled = [bool]$mp.AMServiceEnabled
    $av.signature_last_updated = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("o") } else { $null }
} catch { $av.error = $_.Exception.Message }

$usb = [ordered]@{ source = "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start (3 = enabled, 4 = disabled)" }
try {
    $usb.start_value = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name Start -ErrorAction Stop).Start
    $usb.usb_storage_blocked = ($usb.start_value -eq 4)
} catch { $usb.error = $_.Exception.Message }
try {
    $deny = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" -ErrorAction Stop
    $usb.removable_storage_deny_all = [bool]$deny.Deny_All
} catch { $usb.removable_storage_deny_all = $null }

$patch = [ordered]@{ source = "Get-HotFix (installed Windows updates; InstalledOn of the newest)" }
try {
    $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending
    $patch.hotfix_count = @($hf).Count
    if ($hf) {
        $patch.latest_hotfix_id = $hf[0].HotFixID
        $patch.latest_installed_utc = ([datetime]$hf[0].InstalledOn).ToUniversalTime().ToString("o")
        $patch.days_since_latest = [math]::Round(((Get-Date) - [datetime]$hf[0].InstalledOn).TotalDays, 1)
    }
} catch { $patch.error = $_.Exception.Message }
# Get-HotFix misses many Windows 11 cumulative updates, so also read the Windows Update history (read-only COM).
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $n = $searcher.GetTotalHistoryCount()
    if ($n -gt 0) {
        $hist = $searcher.QueryHistory(0, [math]::Min($n, 3000)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 }
        $sec = $hist | Where-Object { $_.Title -match 'Cumulative Update for Windows|Security Update for' -and $_.Title -notmatch 'Security platform' } | Sort-Object Date -Descending | Select-Object -First 1
        $any = $hist | Sort-Object Date -Descending | Select-Object -First 1
        if ($any) {
            $patch.wu_latest_success_utc = ([datetime]$any.Date).ToUniversalTime().ToString("o")
            $patch.wu_latest_title = "$($any.Title)"
            $patch.wu_days_since_latest = [math]::Round(((Get-Date).ToUniversalTime() - ([datetime]$any.Date).ToUniversalTime()).TotalDays, 1)
        }
        if ($sec) {
            $patch.wu_latest_security_utc = ([datetime]$sec.Date).ToUniversalTime().ToString("o")
            $patch.wu_latest_security_title = "$($sec.Title)"
            $patch.wu_days_since_security = [math]::Round(((Get-Date).ToUniversalTime() - ([datetime]$sec.Date).ToUniversalTime()).TotalDays, 1)
        }
    }
    $patch.wu_source = "Windows Update history (Microsoft.Update.Session, successful installs)"
} catch { $patch.wu_error = $_.Exception.Message }
# Pending updates from Windows' own cached scan (Online=$false: no download, no install, no network scan).
try {
    $au = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
    if ($au.LastSearchSuccessDate) { $patch.wu_last_search_success_utc = ([datetime]$au.LastSearchSuccessDate).ToUniversalTime().ToString("o") }
    if ($au.LastInstallationSuccessDate) { $patch.wu_last_install_success_utc = ([datetime]$au.LastInstallationSuccessDate).ToUniversalTime().ToString("o") }
    $s2 = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $s2.Online = $false
    $res = $s2.Search("IsInstalled=0 and IsHidden=0")
    $pending = @()
    foreach ($u in $res.Updates) {
        $pending += [ordered]@{ title = "$($u.Title)"; msrc_severity = "$($u.MsrcSeverity)"; released_utc = ([datetime]$u.LastDeploymentChangeTime).ToUniversalTime().ToString("o") }
    }
    $patch.pending_updates = $pending
    $patch.pending_count = $pending.Count
    $patch.pending_critical_count = @($pending | Where-Object { $_.msrc_severity -eq 'Critical' }).Count
    $patch.pending_important_count = @($pending | Where-Object { $_.msrc_severity -eq 'Important' }).Count
    $patch.pending_source = "Windows Update cached scan (IUpdateSearcher, Online=false) - read-only"
} catch { $patch.pending_error = $_.Exception.Message }
try {
    $cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
    $patch.os_build = "$($cv.CurrentBuild).$($cv.UBR)"
    $patch.os_display_version = "$($cv.DisplayVersion)"
} catch {}

$lock = [ordered]@{ source = "HKCU\Control Panel\Desktop (screen-saver lock for the current user)" }
try {
    $desk = Get-ItemProperty "HKCU:\Control Panel\Desktop" -ErrorAction Stop
    $lock.screensaver_active = "$($desk.ScreenSaveActive)" -eq "1"
    $lock.screensaver_secure = "$($desk.ScreenSaverIsSecure)" -eq "1"
    $lock.screensaver_timeout_seconds = ConvertTo-IntOrNull "$($desk.ScreenSaveTimeOut)"
} catch { $lock.error = $_.Exception.Message }
try {
    $ia = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name InactivityTimeoutSecs -ErrorAction Stop).InactivityTimeoutSecs
    $lock.machine_inactivity_limit_seconds = [int]$ia
} catch { $lock.machine_inactivity_limit_seconds = $null }

$bk = [ordered]@{ source = "ES snapshot repository folder timestamps + Sentinel scheduled tasks (metadata only, no data read)" }
try {
    $repo = Join-Path $Root "phase-1\Sentinel AI\es-snapshots"
    $bk.repository_exists = Test-Path $repo
    if ($bk.repository_exists) {
        $snapMeta = Get-ChildItem $repo -File -Filter "snap-*.dat" -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending
        $bk.snapshot_count = @($snapMeta).Count
        if ($snapMeta) {
            $bk.latest_snapshot_utc = $snapMeta[0].LastWriteTimeUtc.ToString("o")
            $bk.days_since_latest_snapshot = [math]::Round(((Get-Date).ToUniversalTime() - $snapMeta[0].LastWriteTimeUtc).TotalDays, 1)
        }
    }
    $off = Join-Path $env:USERPROFILE "OneDrive\Sentinel-AI-Backups\es-snapshots"
    $bk.offhost_copy_exists = Test-Path $off
    if ($bk.offhost_copy_exists) {
        $offSnap = Get-ChildItem $off -File -Filter "snap-*.dat" -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($offSnap) { $bk.offhost_latest_snapshot_utc = $offSnap.LastWriteTimeUtc.ToString("o") }
    }
    $bk.scheduled_tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -match 'Sentinel' -and $_.TaskName -match 'snapshot|backup' } | ForEach-Object {
        $info = $_ | Get-ScheduledTaskInfo
        [ordered]@{ name = $_.TaskName; state = "$($_.State)"; last_run = "$($info.LastRunTime)"; next_run = "$($info.NextRunTime)" }
    })
} catch { $bk.error = $_.Exception.Message }

# BitLocker per fixed drive. The Windows shell property needs no admin rights; method and percentage need admin.
$diskEnc = [ordered]@{ source = "Windows shell property System.Volume.BitLockerProtection (read-only, no key material)"; volumes = @() }
try {
    $shell = New-Object -ComObject Shell.Application
    $states = @{ 0 = "not encryptable"; 1 = "on"; 2 = "off"; 3 = "encrypting"; 4 = "decrypting"; 5 = "suspended"; 6 = "on (locked)" }
    $diskEnc.volumes = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop | Sort-Object DeviceID | ForEach-Object {
        $code = $shell.NameSpace($_.DeviceID + "\").Self.ExtendedProperty("System.Volume.BitLockerProtection")
        $v = [ordered]@{ drive = $_.DeviceID; protection_code = $code; protection_on = ($null -ne $code -and [int]$code -eq 1)
                         state = if ($null -ne $code -and $states.ContainsKey([int]$code)) { $states[[int]$code] } else { "unknown" } }
        try {
            $b = Get-BitLockerVolume -MountPoint $_.DeviceID -ErrorAction Stop | Select-Object VolumeStatus, EncryptionPercentage, EncryptionMethod
            $v.conversion_status = "$($b.VolumeStatus)"; $v.percent_encrypted = $b.EncryptionPercentage; $v.method = "$($b.EncryptionMethod)"
        } catch { }
        $v
    })
} catch { $diskEnc.error = $_.Exception.Message }

# Physical disk health (Storage module; read-only, works without admin rights).
$hw = [ordered]@{ source = "Get-PhysicalDisk (HealthStatus / OperationalStatus) - read-only"; disks = @() }
try {
    $hw.disks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
        [ordered]@{ model = "$($_.FriendlyName)"; media = "$($_.MediaType)"; health = "$($_.HealthStatus)"; operational = "$($_.OperationalStatus -join ',')" }
    })
} catch { $hw.error = $_.Exception.Message }

$out = [ordered]@{
    schema        = "sentinel-windows-policy-v1"
    collected_utc = (Get-Date).ToUniversalTime().ToString("o")
    host          = $env:COMPUTERNAME
    collector     = "scripts/collect_windows_policy.ps1 (read-only)"
    accounts      = $acct
    antivirus     = $av
    removable_media = $usb
    patching      = $patch
    screen_lock   = $lock
    backups       = $bk
    disk_encryption = $diskEnc
    hardware_health = $hw
}
$json = $out | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($OutFile, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $OutFile"

# Same facts for the Phase 5 audit (its container mounts phase-5\docs read-only).
$encFile = Join-Path $Root "phase-5\docs\evidence\disk_encryption.json"
$enc = [ordered]@{ generated_utc = $out.collected_utc; collector = $out.collector; source = $diskEnc.source; volumes = @($diskEnc.volumes) }
if ($diskEnc.error) { $enc.error = $diskEnc.error }
[System.IO.File]::WriteAllText($encFile, ($enc | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $encFile"

# Host maintenance facts for the Phase 5 audit (ISO A.7.13 equipment maintenance, NIST ID.RA-01 host coverage).
# Windows 11 Home/Pro end-of-servicing dates: https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro
$eos = @{ "21H2" = "2023-10-10"; "22H2" = "2024-10-08"; "23H2" = "2025-11-11"; "24H2" = "2026-10-13"; "25H2" = "2027-10-12" }
$osInfo = [ordered]@{ display_version = $patch.os_display_version; build = $patch.os_build }
try { $osInfo.edition = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop).EditionID } catch {}
if ($eos.ContainsKey("$($patch.os_display_version)")) {
    $osInfo.end_of_servicing = $eos["$($patch.os_display_version)"]
    $osInfo.in_servicing = ((Get-Date).ToUniversalTime() -lt [datetime]::ParseExact($osInfo.end_of_servicing, "yyyy-MM-dd", $null))
} else { $osInfo.end_of_servicing = $null; $osInfo.in_servicing = $null }
$osInfo.servicing_source = "Microsoft lifecycle, Windows 11 Home and Pro (dates for Home/Pro editions)"
$pend = @($patch.pending_updates)
$maint = [ordered]@{
    generated_utc = $out.collected_utc; collector = $out.collector; host = $env:COMPUTERNAME
    os = $osInfo
    patching = [ordered]@{
        latest_os_security_update_utc = $patch.wu_latest_security_utc; latest_os_security_update_title = $patch.wu_latest_security_title
        days_since_os_security_update = $patch.wu_days_since_security
        latest_hotfix_id = $patch.latest_hotfix_id; latest_hotfix_utc = $patch.latest_installed_utc; days_since_latest_hotfix = $patch.days_since_latest
        last_install_success_utc = $patch.wu_last_install_success_utc; last_search_success_utc = $patch.wu_last_search_success_utc
        pending_count = $patch.pending_count; pending_critical_count = $patch.pending_critical_count; pending_important_count = $patch.pending_important_count
        pending_driver_or_firmware = @($pend | Where-Object { $_.title -match 'Driver|Firmware|System -' } | ForEach-Object { $_.title })
        error = $patch.wu_error
    }
    antivirus = [ordered]@{ realtime = $av.realtime_protection_enabled; signature_last_updated = $av.signature_last_updated }
    hardware_health = $hw
    screen_lock = $lock
}
$maintFile = Join-Path $Root "phase-5\docs\evidence\host_maintenance.json"
[System.IO.File]::WriteAllText($maintFile, ($maint | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $maintFile"
