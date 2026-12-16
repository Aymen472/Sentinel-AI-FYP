# Watcher for the full CICIDS2017 Friday-WorkingHours.pcap (downloaded by the user with FDM). Non-admin, read-only on the pcap.
# Every 5 min: look for $Name (default: the Hugging Face mirror copy, which must also reach $ExpectedBytes) in the data folder or Downloads. When it exists, no partial download file
# (*.fdmdownload / *.crdownload / *.part) remains next to it, and its size is unchanged for 10 min, compute MD5 and compare with
# Friday-WorkingHours.md5. Match -> run official Java CICFlowMeter offline + parity v2 harness on the whole day -> v4 JSON.
# Mismatch -> log and stop. Log: parity\friday_full_watch.log. Exit 0 = parity done, 2 = MD5 mismatch, 3 = timed out.
param([int]$MaxHours = 16, [string]$Name = "Friday-WorkingHours.hf.pcap", [long]$ExpectedBytes = 8839309056)
$ErrorActionPreference = "Continue"  # PS 5.1: native stderr + Stop would abort the run
$py  = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
$par = "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\parity"
$dataDir = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\data\cicids2017_pcap"
$dirs = @($dataDir, "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Documents\Downloads", "D:\Downloads") | ? { Test-Path $_ }
$out = "$par\java_cfm_out_friday_full"
$log = "$par\friday_full_watch.log"
function Log($m) { "$(Get-Date -Format s) $m" | Out-File -Append -Encoding utf8 $log }

$expected = ((Get-Content "$dataDir\Friday-WorkingHours.md5" -TotalCount 1) -split '\s+')[0].ToLower()
Log "watch start; expected md5 $expected; dirs: $($dirs -join '; ')"
$deadline = (Get-Date).AddHours($MaxHours)
$lastSize = -1; $stableSince = $null; $file = $null
while ((Get-Date) -lt $deadline) {
    $f = Get-ChildItem $dirs -File -Filter $Name -EA SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 1
    $partials = Get-ChildItem $dirs -File -EA SilentlyContinue | ? { $_.Name -match '\.(fdmdownload|crdownload|part)$' -and $_.LastWriteTime -gt (Get-Date).AddDays(-2) }
    if (-not $f) {
        $p = ($partials | % { "$($_.Name)=$([math]::Round($_.Length/1MB,1))MB" }) -join ', '
        Log "no complete file yet; partials: $p"
        $lastSize = -1; $stableSince = $null
    } else {
        if ($f.Length -ne $lastSize -or ($partials -and $ExpectedBytes -le 0)) { $lastSize = $f.Length; $stableSince = Get-Date
            Log "found $($f.FullName) $($f.Length) B; partials present: $([bool]$partials); waiting for stable size" }
        elseif (((Get-Date) - $stableSince).TotalMinutes -ge 10 -and ($ExpectedBytes -le 0 -or $f.Length -eq $ExpectedBytes)) { $file = $f.FullName; break }
        else { Log "size stable $([int]((Get-Date) - $stableSince).TotalMinutes) min ($($f.Length) B)" }
    }
    Start-Sleep -Seconds 300
}
if (-not $file) { Log "TIMED_OUT"; exit 3 }

Log "computing MD5 of $file"
$md5 = (Get-FileHash -Algorithm MD5 -LiteralPath $file).Hash.ToLower()
if ($md5 -ne $expected) { Log "MD5_MISMATCH got $md5 expected $expected; stopping"; exit 2 }
Log "MD5_OK $md5"

New-Item -ItemType Directory -Force $out | Out-Null
Log "java start"
cmd /c "docker run --rm --network none -e JAVA_TOOL_OPTIONS=-Xmx6g -v ""${file}:/in/Friday-WorkingHours.pcap:ro"" -v ""${out}:/out"" sentinel-cicflowmeter:98a5eba /in/Friday-WorkingHours.pcap /out 2>&1" | Select-String 'is done|Packet stats|Exception|Error' | % { "$_" } | Out-File -Append -Encoding utf8 $log
Log "java done: $((Get-ChildItem $out -Filter *.csv | % { "$($_.Name)=$($_.Length)" }) -join ', ')"
Remove-Item Env:PARITY_PREFIX_JSON -EA SilentlyContinue  # whole day, no prefix window
& $py "$par\java_cicflowmeter_parity_v2.py" "$out\Friday-WorkingHours.pcap_Flow.csv" "$par\java_cicflowmeter_parity_v4_friday_full.json" 2>&1 | % { "$_" } | Select-String -NotMatch 'tensorflow|oneDNN|cpu_feature|WARNING|rebuild' | % { "$_" } | Out-File -Append -Encoding utf8 $log
if (Test-Path "$par\java_cicflowmeter_parity_v4_friday_full.json") { Log "PARITY_DONE"; exit 0 } else { Log "PARITY_FAILED"; exit 4 }
