# Registers two Sentinel-AI tasks for the current user (no admin rights, only while logged on, low priority):
#   "Sentinel-AI Daily Backup"          every day 13:00    snapshot + SHA-256 manifest + OneDrive copy
#                                      tried again every hour until that day's backup has succeeded (Docker may be down)
#   "Sentinel-AI Weekly Restore Drill"  every Sunday 15:00 integrity gate + full restore test + asset register refresh
# A run missed because the PC was off starts as soon as possible afterwards.
#
# Register:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\register_backup_tasks.ps1
# Remove:    Unregister-ScheduledTask -TaskName "Sentinel-AI Daily Backup" -Confirm:$false
#            Unregister-ScheduledTask -TaskName "Sentinel-AI Weekly Restore Drill" -Confirm:$false
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $Root "phase-6\.venv-phase6\Scripts\pythonw.exe"
if (-not (Test-Path $Py)) { throw "Not found: $Py" }
$Job = Join-Path $Root "scripts\es_backup_job.py"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 7 `
    -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 15)
# "Restart on failure" does not react to exit code 1, so the hourly repetition is the retry; --if-due makes the rest no-ops.
$daily = New-ScheduledTaskTrigger -Daily -At "13:00"
$daily.Repetition = (New-ScheduledTaskTrigger -Once -At "13:00" -RepetitionInterval (New-TimeSpan -Hours 1) -RepetitionDuration (New-TimeSpan -Hours 23)).Repetition
$jobs = @(
    @{ Name = "Sentinel-AI Daily Backup"; Arg = "backup --if-due"; Trigger = $daily
       Desc = "Sentinel-AI: Elasticsearch snapshot, SHA-256 manifest and verified OneDrive copy." },
    @{ Name = "Sentinel-AI Weekly Restore Drill"; Arg = "drill"; Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At "15:00"
       Desc = "Sentinel-AI: backup integrity gate, full restore test under new names, asset register refresh." }
)
foreach ($j in $jobs) {
    $action = New-ScheduledTaskAction -Execute $Py -Argument "`"$Job`" $($j.Arg)" -WorkingDirectory $Root
    Register-ScheduledTask -TaskName $j.Name -Action $action -Trigger $j.Trigger -Principal $principal -Settings $settings `
        -Description $j.Desc -Force | Out-Null
}
Get-ScheduledTask -TaskName "Sentinel-AI Daily Backup", "Sentinel-AI Weekly Restore Drill" | Select-Object TaskName, State
