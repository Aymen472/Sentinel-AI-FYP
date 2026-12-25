# Replaces the analyst's triage token: makes a new one, puts it on the clipboard (never on the screen), then disables the old one.
# Run by the analyst. The new token is not written to any file; only its salted hash goes into phase-6/config/analysts.json (gitignored).
param([string]$Name = "Aymen", [switch]$ThenCloseCards)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root "phase-6\.venv-phase6\Scripts\python.exe"
$tool = Join-Path $PSScriptRoot "create_analyst_token.py"

$old = @(& $py $tool --list | ForEach-Object { if ($_ -match '^(\w+)\s+active\s+\S+\s+(.+)$' -and $Matches[2].Trim() -eq $Name) { $Matches[1] } })
if ((Read-Host "Naya token banega aur purana band ho jayega. Theek hai to  han  likhein") -notmatch '^\s*(han|haan)\s*$') { Write-Host "Kuch nahi badla."; return }

$new = & $py $tool --name $Name | Where-Object { $_ -match '^sat_\S+$' } | Select-Object -First 1
if (-not $new) { Write-Host "Naya token nahi bana. Purana waisa hi hai. Ye Claude ko batayein." -ForegroundColor Red; return }
Add-Type -AssemblyName System.Windows.Forms
$d = New-Object System.Windows.Forms.DataObject
$d.SetText($new)
$no = New-Object System.IO.MemoryStream(, [byte[]](0, 0, 0, 0))   # keep it out of Windows clipboard history and cloud sync
$d.SetData("CanIncludeInClipboardHistory", $no); $d.SetData("CanUploadToCloudClipboard", $no)
[System.Windows.Forms.Clipboard]::SetDataObject($d, $true, 10, 200)
$new = $null

Write-Host "`nNaya token copy ho gaya hai (screen par nahi dikhaya)." -ForegroundColor Green
Write-Host "Abhi KeePassXC kholein, naya entry banayein, naam 'Sentinel analyst token', Password mein Ctrl+V, phir Save (Ctrl+S)."
while ((Read-Host "KeePassXC mein save ho gaya? Ho gaya to  han  likhein") -notmatch '^\s*(han|haan)\s*$') { }

foreach ($id in $old) { & $py $tool --revoke $id | Out-Null }
$left = @(& $py $tool --list | Where-Object { $_ -match '\sactive\s' -and $_ -match "\s$([regex]::Escape($Name))$" })
Write-Host "Purana token band. Ab '$Name' ke $($left.Count) token active hai (1 hona chahiye)." -ForegroundColor Green
$next = Join-Path $PSScriptRoot "close_reviewed_alerts_20261223.ps1"   # one-time local script, not in the repository
if ($ThenCloseCards -and (Test-Path $next)) { & $next }
