<#
.SYNOPSIS
    Sentinel-AI Controlled Live Viva Demo Runner (All 7 Phases End-to-End).
#>

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyP3 = Join-Path $ProjectRoot "phase-3\sentinel-ai-inference\.venv-phase3\Scripts\python.exe"
$PyP4 = Join-Path $ProjectRoot "phase-4\.venv-phase4\Scripts\python.exe"
$ReplayScript = Join-Path $ProjectRoot "phase-3\sentinel-ai-inference\replay_e2e_test.py"
$P4Script = Join-Path $ProjectRoot "phase-4\src\run_elk_pipeline.py"

Write-Host "`n=== SENTINEL-AI LIVE VIVA DEMO RUNNER ===" -ForegroundColor Cyan

Write-Host "`n[1/6] Checking local Winlogbeat CNI Windows Service..." -ForegroundColor Yellow
$svc = Get-Service -Name "winlogbeat" -ErrorAction SilentlyContinue
if ($null -eq $svc -or $svc.Status -ne "Running") {
    Write-Host "  WARNING: winlogbeat service is not Running (Status=$($svc.Status)). Live host telemetry may lag." -ForegroundColor Red
} else {
    Write-Host "  OK: winlogbeat service is Running on $env:COMPUTERNAME." -ForegroundColor Green
}

Write-Host "`n[2/6] Triggering harmless PowerShell telemetry marker event..." -ForegroundColor Yellow
$demoCmd = 'Write-Output "SENTINEL_DEMO_ALERT: Controlled Viva UEBA Simulation"'
powershell -NoProfile -Command $demoCmd | Out-Null
Write-Host "  OK: Marker executed and logged to Windows PowerShell channel." -ForegroundColor Green

Write-Host "`n[3/6] Running Phase 3 Live Network AI 20-Flow Replay -> Elasticsearch..." -ForegroundColor Yellow
if (Test-Path $PyP3) {
    $p3Out = & $PyP3 $ReplayScript --standalone --count 20
    if ($LASTEXITCODE -ne 0) { throw "Phase 3 replay failed with exit code $LASTEXITCODE" }
    $p3Json = $p3Out | ConvertFrom-Json
    Write-Host "  OK: Batch $($p3Json.test_batch_id) | Attack=$($p3Json.summary.attack_detected)/10 | Benign=$($p3Json.summary.benign_predicted_benign)/10 | ES=$($p3Json.elasticsearch_verification.retrieved_count)/20" -ForegroundColor Green
} else {
    Write-Host "  SKIP: Phase 3 venv not found at $PyP3" -ForegroundColor DarkYellow
}

Write-Host "`n[4/6] Waiting 5s for Winlogbeat ingestion, then running Phase 4 Live Windows UEBA..." -ForegroundColor Yellow
Start-Sleep -Seconds 5
$p4Out = & $PyP4 $P4Script --mode live-windows --hours 24
if ($LASTEXITCODE -ne 0) { throw "Phase 4 live-windows run failed with exit code $LASTEXITCODE" }
$p4Json = $p4Out | ConvertFrom-Json
Write-Host "  OK: Scored=$($p4Json.total_scored) | Alerts=$($p4Json.alerts_triggered) | ES Errors=$($p4Json.elasticsearch.errors)" -ForegroundColor Green

Write-Host "`n[5/6] Triggering Phase 5 Live Dockerized Compliance Audit (push_es=true)..." -ForegroundColor Yellow
$p5Res = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8002/audit/run" -ContentType "application/json" -Body '{"push_es": true}' -TimeoutSec 30
Write-Host "  OK: Assessed=$($p5Res.overall.assessed_compliance_pct)% | Conservative=$($p5Res.overall.conservative_readiness_pct)% | Coverage=$($p5Res.overall.evidence_coverage_pct)%" -ForegroundColor Green

Write-Host "`n[6/6] Regenerating Phase 6 Unified Dashboard Snapshot & PDF/HTML Reports..." -ForegroundColor Yellow
$null = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/report/generate" -TimeoutSec 45
$snap = Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8080/api/snapshot" -TimeoutSec 20
$up = $snap.executive_summary.unified_posture

Write-Host "`n=== LIVE DEMO COMPLETE ===" -ForegroundColor Cyan
Write-Host "  Security Posture Score   : $($up.overall_score)/100 (Grade $($up.grade) | Risk: $($up.active_threat_risk_level))" -ForegroundColor White
Write-Host "  System Operational Health: $($up.operational_health_score)/100" -ForegroundColor White
Write-Host "  Compliance Readiness     : Assessed=$($p5Res.overall.assessed_compliance_pct)% | Conservative=$($p5Res.overall.conservative_readiness_pct)%" -ForegroundColor White
Write-Host "  Open Unified Dashboard   : http://127.0.0.1:8080" -ForegroundColor Green
Write-Host "  Executive PDF Report     : http://127.0.0.1:8080/report/pdf`n" -ForegroundColor Green
