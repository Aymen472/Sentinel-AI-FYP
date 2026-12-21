# Registers "Sentinel-AI Weekly Vulnerability Scan" for the current user (no admin rights, only while logged on, low priority).
# Every Saturday 14:00: refreshes the Trivy databases, scans every running container image and every requirements file,
# and writes phase-5\docs\evidence\vulnerability_scan.json (NIST CSF 2.0 ID.RA-01). Read-only towards the stack.
# A run missed because the PC was off starts as soon as possible afterwards.
#
# Register:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\register_vuln_scan_task.ps1
# Remove:    Unregister-ScheduledTask -TaskName "Sentinel-AI Weekly Vulnerability Scan" -Confirm:$false
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $Root "phase-6\.venv-phase6\Scripts\pythonw.exe"
if (-not (Test-Path $Py)) { throw "Not found: $Py" }
if (-not (Test-Path (Join-Path $Root "tools\trivy\bin\trivy.exe"))) { throw "Trivy not found in tools\trivy\bin" }
$Job = Join-Path $Root "scripts\vuln_scan.py"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 7 `
    -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 30)
$action = New-ScheduledTaskAction -Execute $Py -Argument "`"$Job`" --update-db" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Saturday -At "14:00"
Register-ScheduledTask -TaskName "Sentinel-AI Weekly Vulnerability Scan" -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "Sentinel-AI: Trivy scan of running images and requirements files (ID.RA-01)." -Force | Out-Null
Get-ScheduledTask -TaskName "Sentinel-AI Weekly Vulnerability Scan" | Select-Object TaskName, State
