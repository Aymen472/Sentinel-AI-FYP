# Switches on the Windows logging that the data-theft rules need (Phase 4, data_theft_signals.py). Run as administrator.
#   - audit policy: File System, Removable Storage and Plug and Play Events (success only)
#   - an audit entry (read) on the FILES of each folder in phase-4\config\watched_folders.json; missing folders are created
# Permissions are not changed and nothing is blocked. The old audit policy is saved first in phase-4\logs.
# Changing the audit policy writes event 4719, so the Kibana rule "audit policy changed" will alert once. That is expected.
#
# Enable:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\enable_data_theft_audit.ps1
# Undo:    same command with -Remove
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as administrator." }

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Logs = Join-Path $Root "phase-4\logs"
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Folders = (Get-Content -Raw (Join-Path $Root "phase-4\config\watched_folders.json") | ConvertFrom-Json).folders
# GUIDs, because the subcategory names are translated on non-English Windows
$Sub = [ordered]@{
    "File System"           = "{0CCE921D-69AE-11D9-BED3-505054503030}"
    "Removable Storage"     = "{0CCE9245-69AE-11D9-BED3-505054503030}"
    "Plug and Play Events"  = "{0CCE9248-69AE-11D9-BED3-505054503030}"
}
$Backup = Join-Path $Logs ("audit_policy_before_{0}.csv" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
auditpol /backup /file:"$Backup" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "The current audit policy could not be saved; nothing was changed." }

$everyone = New-Object Security.Principal.SecurityIdentifier("S-1-1-0")
$rule = New-Object Security.AccessControl.FileSystemAuditRule($everyone, "ReadData", "ObjectInherit,ContainerInherit", "InheritOnly", "Success")
foreach ($f in $Folders) {
    if (-not (Test-Path -LiteralPath $f)) {
        if ($Remove) { continue }
        New-Item -ItemType Directory -Path $f | Out-Null
    }
    $acl = Get-Acl -LiteralPath $f -Audit
    if ($Remove) { [void]$acl.RemoveAuditRule($rule) } else { $acl.SetAuditRule($rule) }
    Set-Acl -LiteralPath $f -AclObject $acl
}
$state = if ($Remove) { "disable" } else { "enable" }
foreach ($g in $Sub.Values) {
    auditpol /set /subcategory:"$g" /success:$state | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $g" }
}

$report = foreach ($n in $Sub.Keys) { auditpol /get /subcategory:"$($Sub[$n])" /r | ConvertFrom-Csv | Select-Object Subcategory, "Inclusion Setting" }
$report | Format-Table -AutoSize
foreach ($f in $Folders) {
    if (Test-Path -LiteralPath $f) { "{0}: {1} audit entr(ies)" -f $f, @((Get-Acl -LiteralPath $f -Audit).Audit).Count }
}
"Old audit policy saved in $Backup"
