# Sentinel-AI: generate the Professional Cybersecurity Assessment & AI Auditing Report (PDF) from the command line.
# Runs inside the sentinel-dashboard container (it already has the read-only ES account and the CA certificate).
# Examples:
#   powershell -ExecutionPolicy Bypass -File scripts\generate_assessment_report.ps1 -Range 24h
#   powershell -ExecutionPolicy Bypass -File scripts\generate_assessment_report.ps1 -Range 7d
#   powershell -ExecutionPolicy Bypass -File scripts\generate_assessment_report.ps1 -Start "2026-12-10T09:00" -End "2026-12-13T18:00"   (local PKT time)
#   add -NoAi to skip the local LLM explanations (fast mode)
# Output: phase-6\reports\assessments\<ReportID>.pdf (+ .json data file)
param(
    [ValidateSet("15m", "1h", "24h", "7d", "30d", "90d")]
    [string]$Range = "24h",
    [string]$Start = "",
    [string]$End = "",
    [switch]$NoAi
)
$ErrorActionPreference = "Stop"
$argsList = @("exec", "sentinel-dashboard", "python", "src/generate_assessment_report.py")
if ($Start -or $End) {
    if (-not ($Start -and $End)) { Write-Error "Give both -Start and -End for a custom range." }
    $argsList += @("--start", $Start, "--end", $End)
} else {
    $argsList += @("--range", $Range)
}
if ($NoAi) { $argsList += "--no-ai" }
& docker @argsList
$code = $LASTEXITCODE
$outDir = Join-Path (Split-Path -Parent $PSScriptRoot) "phase-6\reports\assessments"
if ($code -eq 0) { Write-Host "Report saved in: $outDir" -ForegroundColor Green }
exit $code
