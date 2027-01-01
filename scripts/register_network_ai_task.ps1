# Registers "Sentinel-AI Network AI": keeps the network attack AI (8000) and the flow receiver (8001) running through
# phase-3\sentinel-ai-inference\run_services.py, as the current user (no admin rights), only while logged on.
# Without it the two services stop with the window or program that started them, and after a restart the dashboard says
# "Network AI: stopped". It does NOT start the live capture (live_traffic.py).
# Windows tries again every 5 minutes. A second copy ends at once: run_services.py holds a lock (port 48002).
# Based on our group member's script (repository Umair1103/Sentinel-AI, commit b0b8500).
#
# Register:  powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\register_network_ai_task.ps1
# Remove:    Unregister-ScheduledTask -TaskName "Sentinel-AI Network AI" -Confirm:$false
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $Root "phase-2\sentinel-ai-ml\.venv-team\Scripts\pythonw.exe"
if (-not (Test-Path $Py)) { throw "Not found: $Py" }
$Name = "Sentinel-AI Network AI"
$action = New-ScheduledTaskAction -Execute $Py -Argument "`"$(Join-Path $Root 'phase-3\sentinel-ai-inference\run_services.py')`"" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(5) -RepetitionInterval (New-TimeSpan -Minutes 5)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Sentinel-AI: keeps the network attack AI and the flow receiver running." -Force | Out-Null
Get-ScheduledTask -TaskName $Name | Select-Object TaskName, State
