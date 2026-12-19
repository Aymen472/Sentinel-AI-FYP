<#
.SYNOPSIS
  Stores (or replaces) your Google Gemini API key for "Ask Sentinel" and "Investigate", then restarts only the dashboard.
.DESCRIPTION
  Create a free key at https://aistudio.google.com/apikey and run this script. Run it again whenever you have a new key:
  the old one is replaced. The key is typed into a hidden prompt, so it is not shown and does not enter the command history.
  It is checked with Google first (a wrong or expired key is not saved) and then kept in phase-6\.env.gemini, which is
  gitignored and readable only by your Windows account, SYSTEM and Administrators.
  -Remove deletes the key (the dashboard then uses the local assistant).
#>
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$phase6 = Join-Path (Split-Path -Parent $PSScriptRoot) "phase-6"
$file = Join-Path $phase6 ".env.gemini"

if ($Remove) {
    if (Test-Path $file) { Remove-Item $file -Confirm:$false }
    Write-Host "Key removed."
} else {
    $secure = Read-Host "Paste your Gemini API key (it stays hidden), then press Enter" -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr).Trim() } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    if ($key -like 'sk-*') { throw "This is not a Gemini key. Create one at https://aistudio.google.com/apikey. Nothing was saved." }
    if ($key -notmatch '^[A-Za-z0-9_\-\.]{20,}$') { throw "This does not look like a Gemini API key (copy it again, without spaces). Nothing was saved." }

    Write-Host "Checking the key with Google..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $code = 0
    try {
        Invoke-RestMethod -Uri "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1" -Headers @{ "x-goog-api-key" = $key } -TimeoutSec 25 | Out-Null
        $code = 200
    } catch { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } }
    if ($code -in 400, 401, 403) { $key = $null; throw "Google did not accept this key (it is wrong, expired or blocked). Nothing was saved; the old key, if any, is still in place." }
    if ($code -eq 200) { Write-Host "Google accepted the key." -ForegroundColor Green }
    else { Write-Host "Google could not be reached, so the key was not checked. It is saved anyway." -ForegroundColor Yellow }

    if (-not (Test-Path $file)) { New-Item -ItemType File -Path $file | Out-Null }
    icacls $file /inheritance:r /grant:r "$($env:USERNAME):(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    [IO.File]::WriteAllText($file, "GEMINI_API_KEY=$key`n", (New-Object Text.UTF8Encoding $false))
    $key = $null
    Write-Host "Key saved to phase-6\.env.gemini"
}

Push-Location $phase6
try {
    $ErrorActionPreference = "Continue"
    docker compose up -d --no-deps sentinel-dashboard
    if ($LASTEXITCODE -ne 0) { Write-Host "The dashboard did not restart. Is Docker Desktop running?" -ForegroundColor Red; exit 1 }
} finally { Pop-Location }
Write-Host "Done. The dashboard is ready in about 2 minutes: open Ask Sentinel and ask a question."
