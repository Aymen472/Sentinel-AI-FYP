# Registers "Sentinel-AI Live Insider Scoring": runs phase-4\src\live_insider_job.py every 10 minutes as the
# current user, with limited rights (no admin), only while the user is logged on, low priority, 10-minute time limit.
# The job only READS Windows events from Elasticsearch, scores them with the frozen Phase 4 model and writes alerts
# to sentinel-insider-alerts. Log: phase-4\logs\live_insider_job.log
#
# Register:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\register_live_insider_task.ps1
# Remove:    Unregister-ScheduledTask -TaskName "Sentinel-AI Live Insider Scoring" -Confirm:$false
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $Root "phase-4\.venv-phase4\Scripts\pythonw.exe"
if (-not (Test-Path $Py)) { $Py = Join-Path $Root "phase-4\.venv-phase4\Scripts\python.exe" }
$Job = Join-Path $Root "phase-4\src\live_insider_job.py"
$Name = "Sentinel-AI Live Insider Scoring"

$action = New-ScheduledTaskAction -Execute $Py -Argument "`"$Job`"" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 7
Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Sentinel-AI Phase 4: score live Windows events every 10 min (frozen model, read-only on events)." -Force | Out-Null
Get-ScheduledTask -TaskName $Name | Select-Object TaskName, State
