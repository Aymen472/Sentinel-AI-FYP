# Lists missing Windows updates and installed programs that have a newer version (NIST CSF 2.0 ID.RA-01).
# Trivy covers containers and Python packages but not Windows, so this fills that gap. It installs and changes nothing.
# "A newer version exists" is not the same as "has a known security hole": treat the program list as things to update.
# Writes phase-5\docs\evidence\windows_patch_status.json (git-ignored).
#   powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\windows_patch_check.ps1
# Based on our group member's script (repository Umair1103/Sentinel-AI, commit b0b8500).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Out = Join-Path $Root "phase-5\docs\evidence\windows_patch_status.json"
$errors = @()

$updates = @()
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    foreach ($u in $searcher.Search("IsInstalled=0 and IsHidden=0").Updates) {
        $updates += [ordered]@{ title = $u.Title; severity = $(if ($u.MsrcSeverity) { $u.MsrcSeverity } else { $null })
                                optional = [bool]$u.BrowseOnly; driver = ($u.Type -eq 2); kb = @($u.KBArticleIDs | ForEach-Object { "KB$_" }); cves = @($u.CveIDs | ForEach-Object { "$_" }) }
    }
} catch { $errors += "Windows Update: $($_.Exception.Message)" }

$programs = @()
try {
    $winget = (Get-Command winget -ErrorAction Stop).Source
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $lines = & $winget upgrade --source winget --disable-interactivity | Where-Object { $_ -match '\S' }
    # winget prints a table. The header line gives the column positions.
    $head = $lines | Where-Object { $_ -match 'Name\s+Id\s+Version\s+Available' } | Select-Object -First 1
    if ($head) {
        $head = $head.Substring($head.IndexOf("Name"))
        $c = @("Id", "Version", "Available" | ForEach-Object { $head.IndexOf($_) })
        foreach ($l in $lines) {
            if ($l.Length -gt $c[2] -and $l -notmatch '^-+$' -and $l -notmatch 'Name\s+Id\s+Version') {
                $id = $l.Substring($c[0], $c[1] - $c[0]).Trim()
                if ($id -match '^\S+\.\S+$') {
                    $programs += [ordered]@{ name = $l.Substring(0, $c[0]).Trim(); id = $id
                                             installed = $l.Substring($c[1], $c[2] - $c[1]).Trim(); available = ($l.Substring($c[2]).Trim() -split '\s+')[0] }
                }
            }
        }
    }
} catch { $errors += "winget: $($_.Exception.Message)" }

$last = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
$result = [ordered]@{
    control = "ID.RA-01"; generated_utc = (Get-Date).ToUniversalTime().ToString("o"); ok = ($errors.Count -eq 0)
    host = $env:COMPUTERNAME; windows_build = [Environment]::OSVersion.Version.ToString()
    last_installed_update = $(if ($last) { [ordered]@{ kb = $last.HotFixID; date = $last.InstalledOn.ToString("yyyy-MM-dd") } } else { $null })
    missing_updates_required = @($updates | Where-Object { -not $_.optional }).Count
    missing_updates_optional = @($updates | Where-Object { $_.optional }).Count
    missing_drivers = @($updates | Where-Object { $_.driver }).Count
    outdated_programs = $programs.Count
    note = "A newer program version does not prove a known security hole. Programs that winget does not know are not checked. No missing update does not mean safe when Microsoft has ended support for this Windows version: check windows_build."
    errors = $errors; missing_updates = $updates; programs = $programs
}
[IO.File]::WriteAllText($Out, ($result | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
"Missing updates: $($result.missing_updates_required) required, $($result.missing_updates_optional) optional, $($result.missing_drivers) of them drivers. Programs with a newer version: $($programs.Count). Errors: $($errors.Count)"
