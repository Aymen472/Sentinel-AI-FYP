# Long live network capture of this PC for the R7 self-baseline shadow (run in PowerShell as Administrator).
# R7 learns each computer from its own first 16 active 15-minute windows (at least 4 hours of use) before it can
# score anything, so a 25-minute capture is not enough. Default: 6 hours. Use the PC normally (browsing, Teams,
# updates, study). No attacks. Keep the charger in and do not let the PC sleep or sign out while it runs.
# Nothing is blocked or changed; packets are only recorded to D:\live_long_<date>.
# Afterwards tell Claude "long capture ready": it converts the files and sends the flows through the live path
# (Java CICFlowMeter -> v11m_combo decides as before -> R7 shadow only logs what it would add).
param([double]$Hours = 6)
$ErrorActionPreference = "Continue"
$dir = "D:\live_long_$((Get-Date).ToString('yyyyMMdd_HHmm'))"
New-Item -ItemType Directory -Force $dir | Out-Null
pktmon stop 2>$null | Out-Null
pktmon filter remove | Out-Null
"start_utc $((Get-Date).ToUniversalTime().ToString('s')) hours $Hours" | Out-File "$dir\capture_times.txt" -Encoding utf8
# multi-file: a new 1 GB file each time one is full, nothing is overwritten (the default "circular" mode overwrites)
pktmon start --capture --comp nics --pkt-size 0 -s 1024 -m multi-file -f "$dir\live.etl"
Write-Host "Capturing for $Hours hours into $dir ... use the PC normally. Do not close this window." -ForegroundColor Cyan
$end = (Get-Date).AddHours($Hours)
while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds 300
    $gb = [math]::Round(((Get-ChildItem $dir -Filter *.etl | Measure-Object Length -Sum).Sum / 1GB), 2)
    $free = [math]::Round((Get-PSDrive D).Free / 1GB, 1)
    Write-Host ("{0:HH:mm}  captured {1} GB, D: free {2} GB" -f (Get-Date), $gb, $free)
    if ($free -lt 20) { Write-Host "D: has less than 20 GB free, stopping early." -ForegroundColor Yellow; break }
}
pktmon stop
"end_utc $((Get-Date).ToUniversalTime().ToString('s'))" | Out-File "$dir\capture_times.txt" -Append -Encoding utf8
Get-ChildItem $dir -Filter *.etl | ForEach-Object { pktmon etl2pcap $_.FullName -o ($_.FullName -replace '\.etl$', '.pcapng') | Out-Null }
Get-ChildItem $dir -Filter *.pcapng | ForEach-Object { "{0}  {1:N0} bytes" -f $_.FullName, $_.Length }
Write-Host "Done. Tell Claude: long capture ready ($dir)." -ForegroundColor Green
