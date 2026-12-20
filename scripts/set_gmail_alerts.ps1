<#
.SYNOPSIS
  Turns on REAL e-mail alerts (High/Critical alerts, daily digest, back-online notice) for the Phase 6 SOC dashboard
  using a Gmail App Password, then restarts only the dashboard and sends one test e-mail.
.DESCRIPTION
  1. Create a Gmail App Password first: https://myaccount.google.com/apppasswords (needs 2-Step Verification on).
  2. Run:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\set_gmail_alerts.ps1
  The App Password is typed into a hidden prompt (or taken from the clipboard), so it is never shown and never enters the
  command history. It is kept only in phase-6\.env.smtp, which is gitignored and readable only by your Windows account,
  SYSTEM and Administrators. If Gmail rejects the test login, the file is removed again and the dashboard stays in dry-run.
  -Remove deletes the settings (the notifier goes back to dry-run: e-mails are written to phase-6\reports\outbox\).
#>
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$phase6 = Join-Path (Split-Path -Parent $PSScriptRoot) "phase-6"
$file = Join-Path $phase6 ".env.smtp"

function Stop-WithMessage([string]$text) { Write-Host $text -ForegroundColor Red; exit 1 }
function Restart-Dashboard {
    Push-Location $phase6
    try {
        $ErrorActionPreference = "Continue"
        docker compose up -d --no-deps sentinel-dashboard
        if ($LASTEXITCODE -ne 0) { Write-Host "The dashboard did not restart. Is Docker Desktop running?" -ForegroundColor Red; exit 1 }
    } finally { Pop-Location }
}

if ($Remove) {
    if (Test-Path $file) { Remove-Item $file -Confirm:$false }
    Write-Host "Gmail settings removed. The notifier goes back to dry-run."
    Restart-Dashboard
    exit 0
}

$gmail = (Read-Host "Your Gmail address (the account where you made the App Password)").Trim()
if ($gmail -notmatch '^[^@\s]+@(gmail|googlemail)\.com$') { Stop-WithMessage "This does not look like a Gmail address. Nothing was saved." }
$to = (Read-Host "Send alerts to (press Enter for the same address, or type several separated by commas)").Trim()
if (-not $to) { $to = $gmail }
foreach ($a in ($to -split ',')) { if ($a.Trim() -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { Stop-WithMessage "'$($a.Trim())' is not an e-mail address. Nothing was saved." } }

Write-Host "Copy the 16-letter App Password from the Google page first."
$secure = Read-Host "Then press Enter here (or right-click to paste it, it stays hidden, and press Enter)" -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $pw = ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)) -replace '[^A-Za-z]', '' } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
$fromClipboard = $false
if ($pw.Length -ne 16) {
    $typed = $pw.Length
    $pw = ((Get-Clipboard -Raw -ErrorAction SilentlyContinue) -as [string]) -replace '[^A-Za-z]', ''
    $fromClipboard = $true
    if ($pw.Length -ne 16) { $n = $pw.Length; $pw = $null; Stop-WithMessage "An App Password has 16 letters ($typed were pasted, $n are on the clipboard). Copy it again and re-run. Nothing was saved." }
    Write-Host "Using the App Password from the clipboard."
}

if (-not (Test-Path $file)) { New-Item -ItemType File -Path $file | Out-Null }
icacls $file /inheritance:r /grant:r "$($env:USERNAME):(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
$lines = "SMTP_HOST=smtp.gmail.com`nSMTP_PORT=587`nSMTP_USER=$gmail`nSMTP_APP_PASSWORD=$pw`nALERT_EMAIL_TO=$to`n"
[IO.File]::WriteAllText($file, $lines, (New-Object Text.UTF8Encoding $false))
$pw = $null; $lines = $null
if ($fromClipboard) { try { Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.Clipboard]::Clear() } catch { } }
Write-Host "Settings saved to phase-6\.env.smtp. Restarting the dashboard..."
Restart-Dashboard

Write-Host "Waiting for the dashboard, then sending one test e-mail (up to 3 minutes)..."
$py = "import sys; sys.path.insert(0,'src'); from notifier import Notifier; n=Notifier('/app/reports', None); r=n.deliver('test','[Sentinel-AI] Test e-mail: real alerting is ON','This is a test from the Sentinel-AI SOC dashboard. High/Critical alerts, the daily digest and back-online notices will now arrive at this address.'); print('MODE='+n.mode); print('RESULT='+str(r.get('result'))); print('ERROR='+str(r.get('error','')))"
$out = ""
$ErrorActionPreference = "Continue"
for ($i = 0; $i -lt 18; $i++) {
    Start-Sleep -Seconds 10
    $out = (docker exec sentinel-dashboard python -c $py 2>&1 | Out-String)
    if ($out -match 'RESULT=') { break }
}
if ($out -match 'RESULT=sent') {
    Write-Host "Test e-mail sent. Check the inbox (and Spam) of: $to" -ForegroundColor Green
} elseif ($out -match 'RESULT=failed') {
    $err = ([regex]::Match($out, 'ERROR=(.*)')).Groups[1].Value
    Remove-Item $file -Confirm:$false
    Restart-Dashboard
    Stop-WithMessage "Gmail did not accept the login or the e-mail: $err`nThe settings were removed again (dashboard stays in dry-run). Check the address and make a new App Password, then re-run."
} else {
    Write-Host "The dashboard did not answer in time, so the test was not sent. Settings are kept; re-run this script in a few minutes." -ForegroundColor Yellow
}
