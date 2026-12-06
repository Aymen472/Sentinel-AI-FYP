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
Write-Host "Readiness gate: waiting (up to 7 min) for all 5 containers healthy, ES cluster not red, Kibana 200..." -ForegroundColor DarkGray
# Progress lines from Python go to stderr (shown live); stdout stays pure JSON.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$jsonOut = & $Py $EvalScript @args
$exitCode = $LASTEXITCODE
$ErrorActionPreference = $prevEap

$result = ($jsonOut | Out-String) | ConvertFrom-Json
if ($exitCode -eq 2) {
    Write-Host "`nVerdict: $($result.verdict)" -ForegroundColor Yellow
    Write-Host "Stack state: $($result.readiness | ConvertTo-Json -Compress)"
    Write-Host "No checks were run and the last promoted report was kept. Logged to: $($result.outputs.history_json)"
    Write-Host "Wait for Docker/ELK to finish starting, then run this script again.`n"
    exit 2
}
Write-Host "`nVerdict: $($result.verdict)  (Elapsed: $($result.total_eval_seconds)s)" -ForegroundColor $(if ($result.check_counts.FAIL -eq 0) { "Green" } else { "Red" })
Write-Host "Counts : PASS=$($result.check_counts.PASS)  WARN=$($result.check_counts.WARN)  FAIL=$($result.check_counts.FAIL)`n"

$result.checks | Format-Table -AutoSize phase, check, status, latency_ms, detail

Write-Host "Visual Dashboards & Reports:" -ForegroundColor Cyan
Write-Host "  Unified Web Dashboard : http://127.0.0.1:8080"
Write-Host "  Executive PDF Report  : http://127.0.0.1:8080/report/pdf"
Write-Host "  Phase 5 Compliance    : http://127.0.0.1:8002/report"
Write-Host "  Kibana Unified View   : https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1"
Write-Host "  Phase 7 Scorecard HTML: $($result.outputs.html)"
Write-Host "  Phase 7 Scorecard PDF : $($result.outputs.pdf)"
Write-Host "  Run history (JSON)    : $($result.outputs.history_json)`n"

if ($exitCode -ne 0) {
    exit $exitCode
}
