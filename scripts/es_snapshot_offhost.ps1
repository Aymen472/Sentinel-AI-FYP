<#
.SYNOPSIS
    Copy the Elasticsearch snapshot repository to a second location and verify every file by SHA-256.

.DESCRIPTION
    Source: phase-1\Sentinel AI\es-snapshots (filled by scripts\es_snapshot.ps1).
    The copy is additive: robocopy /E without /MIR or /PURGE, so nothing is ever deleted at the
    destination (older snapshot generations stay there until you remove them yourself).
    After copying, every source file is hashed (SHA-256) and compared with its destination copy.
    A manifest JSON (counts, total bytes, mismatches, missing files) is written next to the copy
    and to phase-7\reports\offhost_backup_<stamp>.json as evidence.

    Default destination, in order:
      1. a drive on a different PHYSICAL disk than the source (with enough free space),
      2. the signed-in user's OneDrive folder (synced off-host by the OneDrive client),
      3. otherwise the script stops and says why.

    Nothing here touches Elasticsearch, Docker or the live data directory; it only reads the
    snapshot repository files.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\es_snapshot_offhost.ps1
    powershell -ExecutionPolicy Bypass -File scripts\es_snapshot_offhost.ps1 -Destination "E:\SentinelBackups"

.NOTES
    To run it daily (needs your approval; not created automatically):
      schtasks /Create /TN "Sentinel-AI ES offhost copy" /SC DAILY /ST 02:30 /RL LIMITED `
        /TR "powershell -NoProfile -ExecutionPolicy Bypass -File \"D:\Sentinel_AI_Project\scripts\es_snapshot_offhost.ps1\""
#>
[CmdletBinding()]
param(
    [string]$Destination = "",
    [string]$Source = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Source) { $Source = Join-Path $ProjectRoot "phase-1\Sentinel AI\es-snapshots" }
if (-not (Test-Path $Source)) { throw "Snapshot repository not found: $Source (run scripts\es_snapshot.ps1 first)." }
$Source = (Resolve-Path $Source).Path

$srcFiles = @(Get-ChildItem -LiteralPath $Source -Recurse -File)
$srcBytes = [int64](($srcFiles | Measure-Object Length -Sum).Sum)
if ($srcFiles.Count -eq 0) { throw "Snapshot repository is empty: $Source" }

function Get-DiskNumberForDrive([string]$letter) {
    try { return (Get-Partition -DriveLetter $letter -ErrorAction Stop | Select-Object -First 1).DiskNumber } catch { return $null }
}

$destKind = "parameter"
if (-not $Destination) {
    $srcLetter = $Source.Substring(0, 1)
    $srcDisk = Get-DiskNumberForDrive $srcLetter
    $need = [int64]($srcBytes * 1.5) + 1GB
    $other = Get-PSDrive -PSProvider FileSystem | Where-Object {
        $_.Name.Length -eq 1 -and $_.Name -ne $srcLetter -and $_.Free -gt $need -and
        ($null -ne (Get-DiskNumberForDrive $_.Name)) -and ((Get-DiskNumberForDrive $_.Name) -ne $srcDisk)
    } | Sort-Object Free -Descending | Select-Object -First 1
    if ($other) {
        $Destination = Join-Path ($other.Name + ":\") "Sentinel-AI-Backups\es-snapshots"
        $destKind = "other_physical_disk"
    } elseif ($env:OneDrive -and (Test-Path $env:OneDrive)) {
        $Destination = Join-Path $env:OneDrive "Sentinel-AI-Backups\es-snapshots"
        $destKind = "onedrive"
    } else {
        throw "No second physical disk with enough free space and no OneDrive folder found. Pass -Destination explicitly (e.g. a USB drive or network share)."
    }
}

$destRoot = Split-Path -Parent $Destination
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$destDrive = (Get-Item $Destination).PSDrive
if ($destDrive -and $destDrive.Free -lt $srcBytes) { throw "Not enough free space at destination ($([math]::Round($destDrive.Free/1MB)) MB free, need $([math]::Round($srcBytes/1MB)) MB)." }

Write-Host "Source      : $Source ($($srcFiles.Count) files, $([math]::Round($srcBytes/1MB,1)) MB)"
Write-Host "Destination : $Destination [$destKind]"

$t0 = Get-Date
# /E copies subfolders incl. empty ones; NO /MIR and NO /PURGE => never deletes at destination.
$robolog = Join-Path $env:TEMP ("sentinel_offhost_robocopy_" + (Get-Date -Format "yyyyMMddTHHmmss") + ".log")
& robocopy $Source $Destination /E /COPY:DAT /DCOPY:T /R:2 /W:2 /NP /NFL /NDL /LOG:$robolog | Out-Null
$rc = $LASTEXITCODE
if ($rc -ge 8) { throw "robocopy failed with exit code $rc (see $robolog)" }
$copySeconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)

Write-Host "Copied (robocopy exit $rc). Verifying SHA-256 of every file..."
$t1 = Get-Date
$mismatches = New-Object System.Collections.Generic.List[object]
$missing = New-Object System.Collections.Generic.List[string]
$verified = 0
$verifiedBytes = [int64]0
foreach ($f in $srcFiles) {
    $rel = $f.FullName.Substring($Source.Length).TrimStart('\')
    $dst = Join-Path $Destination $rel
    if (-not (Test-Path -LiteralPath $dst)) { $missing.Add($rel); continue }
    $hs = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $hd = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
    if ($hs -ne $hd) { $mismatches.Add([ordered]@{ file = $rel; source_sha256 = $hs; dest_sha256 = $hd }) }
    else { $verified++; $verifiedBytes += $f.Length }
}
$verifySeconds = [math]::Round(((Get-Date) - $t1).TotalSeconds, 2)
$destFiles = @(Get-ChildItem -LiteralPath $Destination -Recurse -File)
$extraAtDest = [int]$destFiles.Count - [int]$srcFiles.Count + [int]$missing.Count
if ($extraAtDest -lt 0) { $extraAtDest = 0 }

$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$userProfile = [regex]::Escape($env:USERPROFILE)
$manifest = [ordered]@{
    module                 = "es-snapshot-offhost-copy"
    generated_utc          = (Get-Date).ToUniversalTime().ToString("o")
    source                 = ($Source -replace $userProfile, '%USERPROFILE%')
    destination            = ($Destination -replace $userProfile, '%USERPROFILE%')
    destination_kind       = $destKind
    copy_mode              = "robocopy /E (additive, no deletes at destination)"
    robocopy_exit_code     = $rc
    source_file_count      = $srcFiles.Count
    source_total_bytes     = $srcBytes
    verified_file_count    = $verified
    verified_total_bytes   = $verifiedBytes
    mismatch_count         = $mismatches.Count
    missing_count          = $missing.Count
    destination_file_count = $destFiles.Count
    extra_files_at_destination = $extraAtDest
    copy_seconds           = $copySeconds
    verify_seconds         = $verifySeconds
    mismatches             = $mismatches.ToArray()
    missing                = @($missing | Select-Object -First 50)
    verdict                = $(if ($mismatches.Count -eq 0 -and $missing.Count -eq 0) { "VERIFIED" } else { "MISMATCH" })
}
$json = $manifest | ConvertTo-Json -Depth 6
$utf8 = New-Object System.Text.UTF8Encoding($false)
$manifestDir = Join-Path $destRoot "manifests"
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
$m1 = Join-Path $manifestDir "es_snapshot_offhost_$stamp.json"
[IO.File]::WriteAllText($m1, $json, $utf8)
$m2 = Join-Path $ProjectRoot "phase-7\reports\offhost_backup_$stamp.json"
[IO.File]::WriteAllText($m2, $json, $utf8)

Write-Host ""
Write-Host "Verdict     : $($manifest.verdict)" -ForegroundColor $(if ($manifest.verdict -eq "VERIFIED") { "Green" } else { "Red" })
Write-Host "Files       : $verified / $($srcFiles.Count) verified, mismatches=$($mismatches.Count), missing=$($missing.Count)"
Write-Host "Bytes       : $verifiedBytes"
Write-Host "Manifest    : $m1"
Write-Host "Evidence    : $m2"
if ($manifest.verdict -ne "VERIFIED") { exit 1 }
