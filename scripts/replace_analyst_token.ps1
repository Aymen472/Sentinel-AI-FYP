# Replaces the analyst's triage token: disables every active one, makes a new one and puts it on the clipboard (never on the screen).
# Run by the analyst. The new token is not written to any file; only its salted hash goes into phase-6/config/analysts.json (gitignored).
# The questions take only the Enter key and show nothing, so a token pasted at the wrong moment is neither shown nor used.
# If the script is stopped before the token is saved, the new token is disabled again.
param([string]$Name = "Aymen", [switch]$ThenCloseCards)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root "phase-6\.venv-phase6\Scripts\python.exe"
$tool = Join-Path $PSScriptRoot "create_analyst_token.py"

function Wait-Enter([string]$Text) {
    Write-Host $Text -ForegroundColor Yellow
    while ([Console]::KeyAvailable) { [void][Console]::ReadKey($true) }
    while ([Console]::ReadKey($true).Key -ne [ConsoleKey]::Enter) { }
}
function Get-ActiveId { @(& $py $tool --list | ForEach-Object { if ($_ -match '^(\w+)\s+active\s+\S+\s+(.+)$' -and $Matches[2].Trim() -eq $Name) { $Matches[1] } }) }

Wait-Enter "Purane token band honge aur naya banega. Shuru karne ke liye sirf ENTER dabayein (rokne ke liye Ctrl+C)."
foreach ($id in (Get-ActiveId)) { & $py $tool --revoke $id | Out-Null }
if (@(Get-ActiveId).Count -ne 0) { Write-Host "Purana token band nahi hua. Ye Claude ko batayein." -ForegroundColor Red; return }
Write-Host "Purane sab token band ho gaye." -ForegroundColor Green

$new = & $py $tool --name $Name | Where-Object { $_ -match '^sat_\S+$' } | Select-Object -First 1
if (-not $new) { Write-Host "Naya token nahi bana. Ye Claude ko batayein." -ForegroundColor Red; return }
$newId = $new.Split("_")[1]
$saved = $false
try {
    Add-Type -AssemblyName System.Windows.Forms
    $d = New-Object System.Windows.Forms.DataObject
    $d.SetText($new)
    $no = New-Object System.IO.MemoryStream(, [byte[]](0, 0, 0, 0))   # keep it out of Windows clipboard history and cloud sync
    $d.SetData("CanIncludeInClipboardHistory", $no); $d.SetData("CanUploadToCloudClipboard", $no)
    [System.Windows.Forms.Clipboard]::SetDataObject($d, $true, 10, 200)
    $secure = ConvertTo-SecureString $new -AsPlainText -Force
    $new = $null

    Write-Host "`nNaya token copy ho gaya hai (screen par nahi dikhaya)." -ForegroundColor Green
    Write-Host "KeePassXC kholein, entry 'Sentinel analyst token' ke Password khane mein Ctrl+V karein, phir Ctrl+S."
    Write-Host "Token sirf KeePassXC mein paste karna hai. Yahan ya chat mein nahi."
    Wait-Enter "`nKeePassXC mein save ho jaye to yahan wapas aa kar sirf ENTER dabayein."
    $saved = $true
} finally {
    $new = $null
    if (-not $saved) { & $py $tool --revoke $newId | Out-Null; Write-Host "Beech mein ruk gaya: naya token bhi band kar diya. Command dobara chalayein." -ForegroundColor Yellow }
    try { [System.Windows.Forms.Clipboard]::Clear() } catch { }
}
Write-Host "'$Name' ke $(@(Get-ActiveId).Count) token active hai (1 hona chahiye). Clipboard saaf kar diya." -ForegroundColor Green
$next = Join-Path $PSScriptRoot "close_reviewed_alerts_20261223.ps1"   # one-time local script, not in the repository
if ($ThenCloseCards -and (Test-Path $next)) { & $next -SecureToken $secure }
