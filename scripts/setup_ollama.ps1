# Sentinel-AI: install Ollama (local LLM runtime) and pull a small model, keeping models on D:.
# Approved by the project owner on 2026-12-13. No cloud LLM API is used.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup_ollama.ps1
param(
    [string]$Model = "qwen2.5:1.5b",
    [string]$Root = "D:\ollama"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$models = Join-Path $Root "models"
$instDir = Join-Path $Root "installer"
$log = Join-Path $Root "setup.log"
New-Item -ItemType Directory -Force $models, $instDir | Out-Null
function Log($m) { $line = "[{0}] {1}" -f (Get-Date -Format s), $m; Write-Host $line; Add-Content -Path $log -Value $line }

# 1. Models on D: (user environment variable, read by Ollama at start)
[Environment]::SetEnvironmentVariable("OLLAMA_MODELS", $models, "User")
$env:OLLAMA_MODELS = $models
Log "OLLAMA_MODELS=$models"

# 2. Installer from the official site, signature checked before running
$exe = Join-Path $instDir "OllamaSetup.exe"
$ollamaExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
if (-not (Test-Path $ollamaExe)) {
    # Resumable download (the link is slow and drops): curl.exe -C - continues a partial file.
    $url = "https://ollama.com/download/OllamaSetup.exe"
    $expected = [int64]((& curl.exe -sIL $url | Select-String -Pattern "^content-length:" | Select-Object -Last 1).ToString().Split(":")[1].Trim())
    Log ("Downloading $url ({0:N0} MB, resumable)" -f ($expected / 1MB))
    for ($try = 1; $try -le 200; $try++) {
        & curl.exe -L -sS -C - --retry 10 --retry-delay 15 --connect-timeout 30 --speed-limit 1024 --speed-time 120 -o $exe $url
        $have = if (Test-Path $exe) { (Get-Item $exe).Length } else { 0 }
        Log ("attempt {0}: {1:N0} / {2:N0} MB" -f $try, ($have / 1MB), ($expected / 1MB))
        if ($have -ge $expected) { break }
        Start-Sleep -Seconds 10
    }
    if ((Get-Item $exe).Length -lt $expected) { throw "Installer download incomplete" }
    Log ("Downloaded {0:N0} MB" -f ((Get-Item $exe).Length / 1MB))
    $sig = Get-AuthenticodeSignature $exe
    Log ("Signature: {0} / {1}" -f $sig.Status, $sig.SignerCertificate.Subject)
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Ollama") { throw "Installer signature is not a valid Ollama signature; aborting." }
    Log "Installing (silent)"
    # Wait for the setup process only (-Wait would also wait for the tray app the installer launches)
    $setup = Start-Process -FilePath $exe -ArgumentList "/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES" -PassThru
    $setup.WaitForExit()
}
if (-not (Test-Path $ollamaExe)) { throw "ollama.exe not found after install at $ollamaExe" }
Log ("Ollama version: " + (& $ollamaExe --version 2>&1 | Out-String).Trim())

# 3. Make sure the server runs with OLLAMA_MODELS on D: (restart any instance started by the installer)
Get-Process -Name "ollama", "ollama app" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Start-Process -FilePath $ollamaExe -ArgumentList "serve" -WindowStyle Hidden
for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-RestMethod "http://127.0.0.1:11434/api/version" -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep -Seconds 1 }
}
Log "Ollama API up on 127.0.0.1:11434"

# 4. Pull the model
Log "Pulling $Model"
for ($try = 1; $try -le 30; $try++) {  # ollama pull resumes partial layers
    & $ollamaExe pull $Model
    if ($LASTEXITCODE -eq 0) { break }
    Log "pull attempt $try failed ($LASTEXITCODE); retrying in 20 s"
    Start-Sleep -Seconds 20
}
if ($LASTEXITCODE -ne 0) { throw "ollama pull failed ($LASTEXITCODE)" }
& $ollamaExe list | ForEach-Object { Log $_ }
Log ("Models folder size: {0:N0} MB" -f ((Get-ChildItem $models -Recurse -File | Measure-Object Length -Sum).Sum / 1MB))
Log "DONE"
