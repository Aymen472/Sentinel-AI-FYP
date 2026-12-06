# Switches Winlogbeat -> Logstash (5044) to TLS with no ingestion gap:
# recreates Logstash with the TLS beats input, then immediately restarts the
# Winlogbeat service so it reconnects over TLS (CA-verified, verification_mode: full).
# Must run in an elevated (Administrator) PowerShell: the service is LocalSystem.
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this script from an Administrator PowerShell." }

$p1  = "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
$wlb = Join-Path $p1 "winlogbeat-9.5.2"

Write-Host "1/4 Checking Winlogbeat config..." -ForegroundColor Cyan
& "$wlb\winlogbeat.exe" test config -c "$wlb\winlogbeat.yml" --path.home "$wlb"
if ($LASTEXITCODE -ne 0) { throw "winlogbeat test config failed" }

Write-Host "2/4 Recreating Logstash with the TLS beats input..." -ForegroundColor Cyan
Push-Location $p1
docker compose up -d --no-deps logstash
Pop-Location
$deadline = (Get-Date).AddMinutes(5)
do {
    Start-Sleep -Seconds 10
    $h = docker inspect -f "{{.State.Health.Status}}" sentinel-logstash
    Write-Host "   logstash: $h"
} until ($h -eq "healthy" -or (Get-Date) -gt $deadline)
if ($h -ne "healthy") { throw "Logstash did not become healthy; see: docker logs sentinel-logstash" }

Write-Host "3/4 Restarting the Winlogbeat service..." -ForegroundColor Cyan
Restart-Service -Name winlogbeat
Start-Sleep -Seconds 5
Get-Service winlogbeat | Format-Table Name, Status -AutoSize

Write-Host "4/4 Testing the TLS connection to Logstash..." -ForegroundColor Cyan
# Logstash reports healthy (API 9600) before the beats listener binds 5044, and Docker's
# port proxy accepts TCP early, so the first handshake can hit EOF. Retry for up to 2 min.
$ok = $false
for ($i = 1; $i -le 12 -and -not $ok; $i++) {
    & "$wlb\winlogbeat.exe" test output -c "$wlb\winlogbeat.yml" --path.home "$wlb"
    if ($LASTEXITCODE -eq 0) { $ok = $true } else { Write-Host "   attempt $i failed, retrying in 10s..."; Start-Sleep -Seconds 10 }
}
if (-not $ok) { throw "winlogbeat test output failed after retries" }
Write-Host "Done: Winlogbeat -> Logstash is now TLS." -ForegroundColor Green
