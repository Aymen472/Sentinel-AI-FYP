<#
.SYNOPSIS
    One-command 7-Phase End-to-End Verification for Sentinel-AI.
#>

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $ProjectRoot "phase-6\.venv-phase6\Scripts\python.exe"
$EvalScript = Join-Path $ProjectRoot "phase-7\src\run_e2e_evaluation.py"

if (-not (Test-Path $Py)) {
    throw "Phase 6/7 Python environment not found at $Py"
}

Write-Host "`n=== Running Sentinel-AI Complete 7-Phase End-to-End Verification ===" -ForegroundColor Cyan
$jsonOut = & $Py $EvalScript
$exitCode = $LASTEXITCODE

$result = $jsonOut | ConvertFrom-Json
Write-Host "`nVerdict: $($result.verdict)  (Elapsed: $($result.total_eval_seconds)s)" -ForegroundColor $(if ($result.check_counts.FAIL -eq 0) { "Green" } else { "Red" })
Write-Host "Counts : PASS=$($result.check_counts.PASS)  WARN=$($result.check_counts.WARN)  FAIL=$($result.check_counts.FAIL)`n"

$result.checks | Format-Table -AutoSize phase, check, status, latency_ms, detail

Write-Host "Visual Dashboards & Reports:" -ForegroundColor Cyan
Write-Host "  Unified Web Dashboard : http://127.0.0.1:8080"
Write-Host "  Executive PDF Report  : http://127.0.0.1:8080/report/pdf"
Write-Host "  Phase 5 Compliance    : http://127.0.0.1:8002/report"
Write-Host "  Kibana Unified View   : http://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1"
Write-Host "  Phase 7 Scorecard HTML: $($result.outputs.html)"
Write-Host "  Phase 7 Scorecard PDF : $($result.outputs.pdf)`n"

if ($exitCode -ne 0) {
    exit $exitCode
}
