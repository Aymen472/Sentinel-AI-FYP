# Registers "Sentinel-AI Daily Rule Check": every day at 13:30 (after the backup) it compares the set-up with NIST CSF 2.0 and
# ISO 27001 and stores the result in Elasticsearch, as the current user without admin rights. A missed run starts later, and
# scripts/daily_compliance_check.py waits until the database has loaded.
# Based on our group member's script (repository Umair1103/Sentinel-AI, commit b0b8500); the waiting is ours.
#
# Register:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\register_rule_check_task.ps1
# Remove:    Unregister-ScheduledTask -TaskName "Sentinel-AI Daily Rule Check" -Confirm:$false
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $Root "phase-5\.venv-phase5\Scripts\pythonw.exe"
if (-not (Test-Path $Py)) { throw "Not found: $Py" }
$Name = "Sentinel-AI Daily Rule Check"
$action = New-ScheduledTaskAction -Execute $Py -Argument "`"$(Join-Path $Root 'scripts\daily_compliance_check.py')`"" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -Daily -At "13:30"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 120) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 7
Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Sentinel-AI Phase 5: daily NIST CSF 2.0 and ISO 27001 check, stored in Elasticsearch." -Force | Out-Null
Get-ScheduledTask -TaskName $Name | Select-Object TaskName, State
