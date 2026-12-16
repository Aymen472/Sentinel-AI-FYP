# 1-minute pktmon test capture (run in PowerShell as Administrator). Captures this PC's network traffic for 60 s,
# converts it to pcapng for CICFlowMeter, and stops pktmon. Nothing else is changed.
$ErrorActionPreference = "Continue"
$dir = "D:\lab_20261217"
New-Item -ItemType Directory -Force $dir | Out-Null
pktmon stop 2>$null | Out-Null
pktmon filter remove | Out-Null
pktmon start --capture --comp nics --pkt-size 0 -s 512 -f "$dir\test.etl"
Write-Host "Capturing for 60 seconds... open a few websites in the browser now." -ForegroundColor Cyan
Start-Sleep -Seconds 60
pktmon stop
pktmon etl2pcap "$dir\test.etl" -o "$dir\test.pcapng"
Get-Item "$dir\test.pcapng" | ForEach-Object { "{0}  {1:N0} bytes" -f $_.FullName, $_.Length }
Write-Host "Done. Tell Claude: test capture ready." -ForegroundColor Green
