# Sentinel-AI Elasticsearch snapshot (repeatable, non-destructive).
# Registers the filesystem repository "sentinel_fs" (path.repo bind-mounted from
# phase-1\Sentinel AI\es-snapshots), snapshots all sentinel-* indices, waits for completion
# and prints the snapshot status. Never restores over live indices.
#
#   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\es_snapshot.ps1"
#   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\es_snapshot.ps1" -TestRestore
#
# -TestRestore restores the snapshot's sentinel-compliance-summary index under a renamed
# "restored-check-*" name, compares document counts with the live index, then deletes ONLY that
# renamed copy. Live indices are never touched.
param(
    [string]$EsUrl = "https://127.0.0.1:9200",
    [string]$Repo = "sentinel_fs",
    [switch]$TestRestore
)
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $ProjectRoot "phase-6\.venv-phase6\Scripts\python.exe"
$Helper = Join-Path $PSScriptRoot "es_snapshot.py"
$argsList = @($Helper, "--es-url", $EsUrl, "--repo", $Repo)
if ($TestRestore) { $argsList += "--test-restore" }
& $Py @argsList
if ($LASTEXITCODE -ne 0) { throw "Snapshot run failed (exit $LASTEXITCODE)" }
