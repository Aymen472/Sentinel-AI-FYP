param(
    [string]$Phase2Dir = "",
    [string]$Phase1Dir = ""
)

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Phase2Dir) {
    $Phase2Dir = [System.IO.Path]::GetFullPath((Join-Path $Here "..\..\phase-2\sentinel-ai-ml"))
}
if (-not $Phase1Dir) {
    $Phase1Dir = [System.IO.Path]::GetFullPath((Join-Path $Here "..\..\phase-1\Sentinel AI"))
}

$Py = Join-Path $Phase2Dir ".venv-team\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    throw "Phase 2 Python environment not found at $Py"
}

$env:PHASE2_ML_DIR = $Phase2Dir

Write-Host "Starting Phase 3 Inference API (port 8000)..." -ForegroundColor Cyan
Start-Process -FilePath $Py -ArgumentList "`"$Here\app.py`"" -WorkingDirectory $Here

Write-Host "Waiting for API /health before starting Flow Receiver (port 8001)..." -ForegroundColor Cyan
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $h = Invoke-RestMethod "http://127.0.0.1:8000/health" -TimeoutSec 2
        if ($h.status -eq "ready") { $ready = $true; break }
    } catch {}
    Start-Sleep -Seconds 1
}

if (-not $ready) {
    throw "Inference API did not respond on http://127.0.0.1:8000/health within 60s."
}

Write-Host "Starting Phase 3 Live Flow Receiver (port 8001 -> ES sentinel-ml-alerts)..." -ForegroundColor Cyan
Start-Process -FilePath $Py -ArgumentList "`"$Here\live_flow_receiver.py`" --phase1-dir `"$Phase1Dir`"" -WorkingDirectory $Here

Write-Host "Phase 3 services started! Test with:" -ForegroundColor Green
Write-Host "  Invoke-RestMethod http://127.0.0.1:8000/health"
Write-Host "  Invoke-RestMethod http://127.0.0.1:8001/health"
