<#
.SYNOPSIS
    Adds the Sentinel-AI MFA host names to the Windows hosts file (run in an ADMINISTRATOR PowerShell).
.DESCRIPTION
    Adds one line:  127.0.0.1 auth.sentinel.lab soc.sentinel.lab kibana.sentinel.lab
    A timestamped backup of the hosts file is made first. Running it twice changes nothing.
    -Remove takes the line out again (also with a backup).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\mfa\add_hosts_entries.ps1
#>
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Please run this script in an Administrator PowerShell." }

$hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$marker = "# Sentinel-AI MFA proxy"
$line = "127.0.0.1 auth.sentinel.lab soc.sentinel.lab kibana.sentinel.lab $marker"
$content = Get-Content -LiteralPath $hosts -ErrorAction Stop
$present = $content | Where-Object { $_ -like "*$marker*" }

if (-not $Remove -and $present) { Write-Host "Already present - nothing to do."; exit 0 }
if ($Remove -and -not $present) { Write-Host "Not present - nothing to do."; exit 0 }

$backup = "$hosts.bak-sentinel-" + (Get-Date -Format "yyyyMMddTHHmmss")
Copy-Item -LiteralPath $hosts -Destination $backup
if ($Remove) {
    $content | Where-Object { $_ -notlike "*$marker*" } | Set-Content -LiteralPath $hosts -Encoding ASCII
    Write-Host "Removed. Backup: $backup"
} else {
    Add-Content -LiteralPath $hosts -Value $line -Encoding ASCII
    Write-Host "Added: $line"
    Write-Host "Backup: $backup"
}
ipconfig /flushdns | Out-Null
Write-Host "DNS cache flushed. Test with:  ping -n 1 soc.sentinel.lab"
