# Resumable download of one CICIDS2017 day pcap from the public Hugging Face mirror bencorn/CICIDS2017 (no login).
# The file is UNTRUSTED until its SHA-256 equals the mirror's published LFS oid (checked at the end).
# Usage: download_day_hf.ps1 -Day Tuesday
# Log: parity\<day>_hf_download.log
param([Parameter(Mandatory = $true)][ValidateSet("Tuesday", "Wednesday", "Thursday")][string]$Day)
$ErrorActionPreference = "Continue"
$files = @{
    Tuesday   = @("Tuesday-WorkingHours.pcap",   11048283608, "080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57")
    Wednesday = @("Wednesday-workingHours.pcap", 13420789612, "cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186")
    Thursday  = @("Thursday-WorkingHours.pcap",  8302500180,  "38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01")
}
$name, $want, $sha = $files[$Day]
$url = "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/pcaps/$name"
$dst = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\data\cicids2017_pcap\$Day-WorkingHours.hf.pcap"
$log = "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\parity\$($Day.ToLower())_hf_download.log"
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
if ($have -ne $want) { Log "DOWNLOAD_INCOMPLETE $have B"; exit 1 }
$got = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
if ($got -eq $sha) { Log "DOWNLOAD_COMPLETE $have B sha256 OK"; exit 0 }
Log "SHA256_MISMATCH $got"; exit 2
