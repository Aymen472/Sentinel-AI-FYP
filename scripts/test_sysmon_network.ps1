# Finds out why Sysmon writes no Event 3 (network connection): loads small variants of the NetworkConnect rule, makes one test
# connection for each, and counts. Keeps the first variant that works; if none does, the original config is loaded again.
# Only the NetworkConnect rule is changed. Run as administrator. Takes 2-4 minutes.
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as administrator." }
$Root   = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Config = Join-Path $Root "phase-1\Sentinel AI\sysmon\sentinel-sysmon.xml"
$Work   = Join-Path $Root "tools\sysmon"
$Exe    = "C:\Windows\Sysmon64.exe"
$original = [IO.File]::ReadAllText($Config)
$group = '(?s)[ \t]*<RuleGroup name="" groupRelation="or">\s*<NetworkConnect onmatch="(?:include|exclude)">.*?</NetworkConnect>\s*</RuleGroup>\r?\n'
if ([regex]::Matches($original, $group).Count -lt 1) { throw "No NetworkConnect rule found in $Config; nothing was changed." }

$loop = '<DestinationIp condition="begin with">127.</DestinationIp><DestinationIp condition="is">::1</DestinationIp><DestinationIp condition="is">0:0:0:0:0:0:0:1</DestinationIp>'
$open = '    <RuleGroup name="" groupRelation="or"><NetworkConnect onmatch="{0}">{1}</NetworkConnect></RuleGroup>' + "`r`n"
$variants = [ordered]@{
    "A exclude loopback only" = $open -f "exclude", $loop
    "B include outgoing only" = $open -f "include", '<Initiated condition="is">true</Initiated>'
    "C log everything"        = $open -f "exclude", ""
}
function Use-Config([string]$Path) {
    & $Exe -c $Path | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Sysmon refused $Path (code $LASTEXITCODE)" }
}
function Measure-Event3 {
    Start-Sleep -Seconds 5
    $t = Get-Date
    foreach ($u in "https://www.microsoft.com", "https://www.example.com") { & curl.exe -s -o NUL --max-time 15 $u }
    Start-Sleep -Seconds 15
    @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 3; StartTime = $t } -ErrorAction SilentlyContinue).Count
}
function New-Variant([string]$Rule) {
    $script:first = $true
    [regex]::Replace($original, $group, { param($m) if ($script:first) { $script:first = $false; $Rule } else { "" } })
}

$good = $null
try {
    Write-Host ("0 current config: Event 3 = {0}" -f (Measure-Event3))
    foreach ($round in "no restart", "after service restart") {
        if ($round -ne "no restart") {
            try { Restart-Service -Name Sysmon64 -Force } catch { Write-Host "service restart was refused: $_"; break }
        }
        foreach ($name in $variants.Keys) {
            $file = Join-Path $Work ("variant-{0}.xml" -f $name.Substring(0, 1))
            [IO.File]::WriteAllText($file, (New-Variant $variants[$name]))
            Use-Config $file
            $n = Measure-Event3
            Write-Host ("{0} ({1}): Event 3 = {2}" -f $name, $round, $n)
            if ($n -gt 0 -and -not $good) { $good = $name }
        }
        if ($good) { break }
    }
} finally {
    if ($good) { [IO.File]::WriteAllText($Config, (New-Variant $variants[$good])) }
    Use-Config $Config
}
if ($good) { Write-Host "RESULT: works with '$good'; saved in $Config and loaded." -ForegroundColor Green }
else { Write-Host "RESULT: no variant gives Event 3; the original config is loaded again." -ForegroundColor Yellow }
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" | Group-Object Id | Sort-Object { [int]$_.Name } | ForEach-Object { "Event {0}: {1}" -f $_.Name, $_.Count }
Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 255 } -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { $_.Message }
