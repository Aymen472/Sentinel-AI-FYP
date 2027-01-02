# Adds Sysmon telemetry (process creation 1, network connection 3, startup registry keys 12-14, DNS query 22) to Sentinel-AI. Run as administrator.
# Logs only: no detection rule reads them yet. They go to their own index sentinel-sysmon-*, so the live insider and Kibana
# rules, which read sentinel-windows-*, keep seeing exactly what they saw before. Full guide: docs\SYSMON_RUNBOOK.md
#
# Enable:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\enable_sysmon.ps1
# Undo:    same command with -Remove
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as administrator." }

$Root   = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$P1     = Join-Path $Root "phase-1\Sentinel AI"
$Config = Join-Path $P1 "sysmon\sentinel-sysmon.xml"
$Wlb    = Join-Path $P1 "winlogbeat-9.5.2"
$Yml    = Join-Path $Wlb "winlogbeat.yml"
$Tool   = Join-Path $Root "tools\sysmon"          # git-ignored
$Exe    = Join-Path $Tool "Sysmon64.exe"
$Py     = Join-Path $Root "phase-6\.venv-phase6\Scripts\python.exe"
$Log    = "Microsoft-Windows-Sysmon/Operational"
$Begin  = "  # sentinel-sysmon begin"
$End    = "  # sentinel-sysmon end"

function Set-Winlogbeat([string]$Text) {
    # The new file is tested under another name first; the live file is only replaced when the test passes.
    $candidate = Join-Path $Wlb "winlogbeat.sysmon-candidate.yml"
    [IO.File]::WriteAllText($candidate, $Text)
    & "$Wlb\winlogbeat.exe" test config -c $candidate --path.home $Wlb
    if ($LASTEXITCODE -ne 0) { throw "The new Winlogbeat config failed its test; the live file was not changed." }
    $backup = "$Yml.bak-sysmon-{0}" -f (Get-Date -Format "yyyyMMdd-HHmmss")
    Copy-Item -LiteralPath $Yml -Destination $backup
    Copy-Item -LiteralPath $candidate -Destination $Yml -Force
    try {
        Restart-Service -Name winlogbeat
        Start-Sleep -Seconds 10
        if ((Get-Service winlogbeat).Status -ne "Running") { throw "Winlogbeat is not running." }
    } catch {
        Copy-Item -LiteralPath $backup -Destination $Yml -Force
        Start-Service -Name winlogbeat
        throw "Winlogbeat did not start with the new config; the old config was put back. $_"
    }
    Write-Host "   old config saved as $backup"
}
$current = [IO.File]::ReadAllText($Yml)
$pattern = "(?s)" + [regex]::Escape($Begin) + ".*?" + [regex]::Escape($End) + "\r?\n"

if ($Remove) {
    if ($current -match $pattern) {
        Write-Host "1/2 Taking the Sysmon channel out of Winlogbeat..." -ForegroundColor Cyan
        Set-Winlogbeat ([regex]::Replace($current, $pattern, ""))
    }
    if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
        Write-Host "2/2 Uninstalling Sysmon..." -ForegroundColor Cyan
        & $Exe -u
        if ($LASTEXITCODE -ne 0) { throw "Sysmon uninstall failed (code $LASTEXITCODE)." }
    }
    Write-Host "Done. The sentinel-sysmon-* data already stored was not deleted." -ForegroundColor Green
    return
}

Write-Host "1/6 Checks before anything is changed..." -ForegroundColor Cyan
foreach ($f in $Config, $Yml, $Py) { if (-not (Test-Path -LiteralPath $f)) { throw "Missing: $f" } }
[void][xml](Get-Content -Raw -LiteralPath $Config)
if (-not (Select-String -Quiet -SimpleMatch "sentinel-sysmon-" -LiteralPath (Join-Path $P1 "logstash\pipelines\logstash.conf"))) {
    throw "logstash.conf has no Sysmon route. Merge the branch sysmon-telemetry first (runbook step 1)."
}
$svc = Get-CimInstance Win32_Service -Filter "Name='winlogbeat'"
if (-not $svc -or $svc.PathName -notlike "*winlogbeat-9.5.2*" -or $svc.PathName -like "*winlogbeat-standard.yml*") {
    throw "The winlogbeat service does not use $Yml ($($svc.PathName)); nothing was changed."
}
$other = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin "Sysmon64", "SysmonDrv" }
if ($other) { throw "Another Sysmon is already installed ($($other.Name -join ', ')); two copies cannot run together." }
if ((docker inspect -f "{{.State.Running}}" sentinel-logstash) -ne "true") { throw "sentinel-logstash is not running. Start Docker Desktop first." }

Write-Host "2/6 Getting Sysmon from Microsoft and checking its signature..." -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $Exe)) {
    New-Item -ItemType Directory -Force -Path $Tool | Out-Null
    $zip = Join-Path $Tool "Sysmon.zip"
    $own = Join-Path $env:USERPROFILE "Downloads\Sysmon.zip"
    if (Test-Path -LiteralPath $own) {
        Write-Host "   using $own"
        Copy-Item -LiteralPath $own -Destination $zip -Force
    } else {
        # Slow line: each try continues where the last one stopped, also when the script is started again.
        $part = "$zip.part"
        for ($try = 1; $try -le 20; $try++) {
            & curl.exe --fail --location --connect-timeout 30 --speed-limit 100 --speed-time 60 -C - -o $part "https://download.sysinternals.com/files/Sysmon.zip"
            if ($LASTEXITCODE -eq 0) { break }
            Write-Host "   download stopped (curl code $LASTEXITCODE), try $try of 20 continues in 5 s..."
            Start-Sleep -Seconds 5
        }
        if ($LASTEXITCODE -ne 0) { throw "Sysmon could not be downloaded; nothing was changed. Run the script again to continue the download." }
        Move-Item -LiteralPath $part -Destination $zip -Force
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $Tool -Force
}
$sig = Get-AuthenticodeSignature -LiteralPath $Exe
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notlike "*O=Microsoft Corporation*") { throw "Sysmon64.exe has no valid Microsoft signature; stopped." }
Write-Host ("   Sysmon {0}, SHA-256 {1}" -f (Get-Item $Exe).VersionInfo.FileVersion, (Get-FileHash $Exe -Algorithm SHA256).Hash)

Write-Host "3/6 Letting the Logstash account write to sentinel-sysmon-*..." -ForegroundColor Cyan
& $Py (Join-Path $Root "scripts\es_least_privilege.py") --only sentinel_logstash_writer
if ($LASTEXITCODE -ne 0) { throw "The Elasticsearch role could not be updated." }

Write-Host "4/6 Restarting Logstash so that it reads the new route..." -ForegroundColor Cyan
# restart, not "compose up": a new container would lose /tmp/sentinel-auth.sincedb and read auth.log again (duplicate events)
docker restart sentinel-logstash | Out-Null
$deadline = (Get-Date).AddMinutes(6)
do { Start-Sleep -Seconds 10; $h = docker inspect -f "{{.State.Health.Status}}" sentinel-logstash; Write-Host "   logstash: $h" } until ($h -eq "healthy" -or (Get-Date) -gt $deadline)
if ($h -ne "healthy") { throw "Logstash is not healthy. See: docker logs --tail 50 sentinel-logstash. Way back: runbook, section 5." }

Write-Host "5/6 Installing Sysmon (this accepts the Sysinternals licence)..." -ForegroundColor Cyan
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) { & $Exe -c $Config } else { & $Exe -accepteula -i $Config }
if ($LASTEXITCODE -ne 0) { throw "Sysmon did not accept the config (code $LASTEXITCODE); Winlogbeat was not changed." }

Write-Host "6/6 Adding the Sysmon channel to Winlogbeat..." -ForegroundColor Cyan
$clean = [regex]::Replace($current, $pattern, "")   # an older Sysmon block is replaced
$block = @($Begin, "  - name: $Log", "    event_id: 1, 3, 4, 12-14, 16, 22, 255", "    ignore_older: 48h", "    processors:",
           "      - drop_fields:", '          fields: ["message"]', "          ignore_missing: true", $End, "") -join "`r`n"
$spot = [regex]::Match($clean, "(?m)^path\.data:")
if (-not $spot.Success) { throw "path.data was not found in $Yml; the Winlogbeat config was not changed." }
$new = $clean.Insert($spot.Index, $block)
if ($new -eq $current) { Write-Host "   already there" } else { Set-Winlogbeat $new }

$t = Get-Date
Resolve-DnsName -Name ("sysmon-check-{0}.example.com" -f (Get-Random)) -ErrorAction SilentlyContinue | Out-Null
Start-Sleep -Seconds 5
foreach ($id in 1, 3, 22) {
    $n = @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $id; StartTime = $t.AddMinutes(-10) } -ErrorAction SilentlyContinue).Count
    Write-Host ("   Event {0,2}: {1} in the last 10 minutes" -f $id, $n)
}
Write-Host "Done. Now check Kibana (runbook step 3) and run verify_all_phases.ps1 (step 4)." -ForegroundColor Green
