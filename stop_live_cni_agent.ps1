<#
.SYNOPSIS
    Cleanly stop background Winlogbeat 9.5.2 agent on this workstation.
#>

$procs = Get-Process winlogbeat -ErrorAction SilentlyContinue
if ($procs) {
    $procs | Stop-Process -Force
    Write-Host "Stopped Winlogbeat agent ($($procs.Count) process)." -ForegroundColor Yellow
} else {
    Write-Host "Winlogbeat is not running." -ForegroundColor DarkGray
}
