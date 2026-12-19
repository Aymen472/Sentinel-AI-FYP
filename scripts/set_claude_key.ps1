<#
.SYNOPSIS
  Stores your Claude API key for "Ask Sentinel" and "Investigate", then restarts only the dashboard.
.DESCRIPTION
  The key is typed into a hidden prompt, so it is not shown and does not enter the command history. It is saved in
  phase-6\.env.claude, which is gitignored and readable only by your Windows account, SYSTEM and Administrators.
  -Remove deletes the key again (the dashboard then uses the local assistant).
#>
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$phase6 = Join-Path (Split-Path -Parent $PSScriptRoot) "phase-6"
$file = Join-Path $phase6 ".env.claude"

if ($Remove) {
    if (Test-Path $file) { Remove-Item $file -Confirm:$false }
    Write-Host "Key removed."
} else {
    $secure = Read-Host "Paste your Claude API key (hidden), then press Enter" -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr).Trim() } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    if ($key -notmatch '^sk-ant-[A-Za-z0-9_\-]{20,}$') { throw "This does not look like a Claude API key (it starts with sk-ant-). Nothing was saved." }
    if ($key -like 'sk-ant-admin*') { throw "This is an Admin key. Create a normal API key instead. Nothing was saved." }
    New-Item -ItemType File -Force -Path $file | Out-Null
    icacls $file /inheritance:r /grant:r "$($env:USERNAME):(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    [IO.File]::WriteAllText($file, "ANTHROPIC_API_KEY=$key`n", (New-Object Text.UTF8Encoding $false))
    $key = $null
    Write-Host "Key saved to phase-6\.env.claude"
}

Push-Location $phase6
try {
    $ErrorActionPreference = "Continue"
    docker compose up -d sentinel-dashboard
    if ($LASTEXITCODE -ne 0) { Write-Host "The dashboard did not restart. Is Docker Desktop running?" -ForegroundColor Red; exit 1 }
} finally { Pop-Location }
Write-Host "Done. The dashboard is ready in about 30 seconds: open Ask Sentinel and ask a question."
