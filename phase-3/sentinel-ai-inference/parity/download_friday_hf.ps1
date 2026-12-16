# Resumable download of CICIDS2017 Friday-WorkingHours.pcap from a public Hugging Face mirror (no login, no cookies).
# The file is UNTRUSTED until its MD5 equals CIC's official value in Friday-WorkingHours.md5 (checked by watch_friday_full.ps1).
# No curl --retry: curl keeps its first -C offset on internal retries and rewrites from there; each outer restart re-reads the size.
# Saved under a separate name so it cannot clash with a browser/FDM download. Log: parity\friday_hf_download.log
$ErrorActionPreference = "Continue"
$url  = "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/pcaps/Friday-WorkingHours.pcap"
$dst  = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\data\cicids2017_pcap\Friday-WorkingHours.hf.pcap"
$want = 8839309056
$log  = "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\parity\friday_hf_download.log"
function Log($m) { "$(Get-Date -Format s) $m" | Out-File -Append -Encoding utf8 $log }
Log "start; target $want B"
for ($i = 1; $i -le 500; $i++) {
    $have = if (Test-Path $dst) { (Get-Item $dst).Length } else { 0 }
    if ($have -ge $want) { break }
    Log "attempt $i from $have B"
    & curl.exe -sS -L -C - --speed-time 120 --speed-limit 10000 -o $dst $url 2>&1 | % { Log "curl: $_" }
    Start-Sleep -Seconds 15
}
$have = if (Test-Path $dst) { (Get-Item $dst).Length } else { 0 }
if ($have -eq $want) { Log "DOWNLOAD_COMPLETE $have B"; exit 0 } else { Log "DOWNLOAD_INCOMPLETE $have B"; exit 1 }
