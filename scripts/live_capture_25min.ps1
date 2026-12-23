# 25-minute live network capture of this PC (run in PowerShell as Administrator).
# Use the PC normally while it runs (browsing, Teams, updates). No attacks. Nothing else is changed.
# Afterwards tell Claude "live capture ready": it converts the file and sends the flows through the live path
# (Java CICFlowMeter -> v11j java5 decides, v4 second opinion -> Elasticsearch -> dashboard).
$ErrorActionPreference = "Continue"
$dir = "D:\live_20261223"
New-Item -ItemType Directory -Force $dir | Out-Null
pktmon stop 2>$null | Out-Null
pktmon filter remove | Out-Null
"start_utc $((Get-Date).ToUniversalTime().ToString('s'))" | Out-File "$dir\capture_times.txt" -Encoding utf8
pktmon start --capture --comp nics --pkt-size 0 -s 1024 -f "$dir\live.etl"
Write-Host "Capturing for 25 minutes... use the PC normally (browse a few sites, open Teams)." -ForegroundColor Cyan
Start-Sleep -Seconds 1500
pktmon stop
"end_utc $((Get-Date).ToUniversalTime().ToString('s'))" | Out-File "$dir\capture_times.txt" -Append -Encoding utf8
pktmon etl2pcap "$dir\live.etl" -o "$dir\live.pcapng"
Get-Item "$dir\live.pcapng" | ForEach-Object { "{0}  {1:N0} bytes" -f $_.FullName, $_.Length }
Write-Host "Done. Tell Claude: live capture ready." -ForegroundColor Green
