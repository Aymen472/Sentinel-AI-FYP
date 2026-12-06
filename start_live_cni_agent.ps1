<#
.SYNOPSIS
    Start Sentinel-AI Live CNI Host Agent (Winlogbeat 9.5.2 + Phase 4 Live Windows UEBA + Dashboard Sync).
.PARAMETER Once
    Run one Winlogbeat-to-Phase-4 UEBA sync + Dashboard refresh pass and exit (leaving Winlogbeat running).
.PARAMETER IntervalSeconds
    Polling interval in seconds for continuous live sync mode (default: 30).
#>
param(
    [switch]$Once,
    [int]$IntervalSeconds = 30
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$WbDir = Join-Path $ProjectRoot "phase-1\Sentinel AI\winlogbeat-9.5.2"
$WbExe = Join-Path $WbDir "winlogbeat.exe"
$P4Py = Join-Path $ProjectRoot "phase-4\.venv-phase4\Scripts\python.exe"
$P4Script = Join-Path $ProjectRoot "phase-4\src\run_elk_pipeline.py"

if (-not (Test-Path $WbExe)) {
    throw "Winlogbeat binary not found at $WbExe"
}

$svc = Get-Service winlogbeat -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq "Running") {
    Write-Host "[WINDOWS SERVICE ACTIVE] Winlogbeat service is running (Security + System + Application + PowerShell)." -ForegroundColor Green
} else {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    $cfgFile = if ($isAdmin) { "winlogbeat.yml" } else { "winlogbeat-standard.yml" }
    $cfgPath = Join-Path $WbDir $cfgFile

    if ($isAdmin) {
        Write-Host "[ADMIN MODE] Security (4624/4625 logons) + System + Application + PowerShell channels active." -ForegroundColor Green
    } else {
        Write-Host "[STANDARD MODE] System + Application + Windows PowerShell channels active." -ForegroundColor Yellow
        Write-Host "  (Tip: Run PowerShell as Administrator to also stream Security 4624/4625 logon events.)" -ForegroundColor DarkGray
    }

    $existing = Get-Process winlogbeat -ErrorAction SilentlyContinue
    if ($existing -and $isAdmin) {
        $existing | Stop-Process -Force
        Start-Sleep -Seconds 1
        $existing = $null
    }

    if (-not $existing) {
        Write-Host "Starting Winlogbeat 9.5.2 on host $env:COMPUTERNAME ($cfgFile -> 127.0.0.1:5044)..." -ForegroundColor Cyan
        Start-Process -FilePath $WbExe -ArgumentList "-c", $cfgPath -WorkingDirectory $WbDir -WindowStyle Hidden
        Start-Sleep -Seconds 3
    } else {
        Write-Host "Winlogbeat already running (PID: $($existing.Id -join ', '))." -ForegroundColor Green
    }
}

function Invoke-LiveSyncPass {
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Scoring live $env:COMPUTERNAME Windows events via Phase 4 UEBA..." -ForegroundColor Cyan
    & $P4Py $P4Script --mode live-windows --hours 48 --host $env:COMPUTERNAME
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Phase 4 live-windows sync exited with code $LASTEXITCODE"
    }
    try {
        $resp = Invoke-RestMethod -Method Post "http://127.0.0.1:8080/api/report/generate" -TimeoutSec 45
        Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Dashboard updated (telemetry=$($resp.total_telemetry_events))." -ForegroundColor Green
    } catch {
        Write-Warning "Phase 6 dashboard refresh skipped/offline: $($_.Exception.Message)"
    }
}

if ($Once) {
    Invoke-LiveSyncPass
    Write-Host "Winlogbeat remains running in background. View live data at http://127.0.0.1:8080" -ForegroundColor Cyan
    exit 0
}

Write-Host "Entering continuous live CNI monitoring loop every ${IntervalSeconds}s (Ctrl+C to stop loop)..." -ForegroundColor Cyan
while ($true) {
    Invoke-LiveSyncPass
    Start-Sleep -Seconds $IntervalSeconds
}
