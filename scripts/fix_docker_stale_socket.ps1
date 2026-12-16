# Docker Desktop 4.91 startup fix for "rename ...engine.sock -> engine.sock.stale: The file cannot be accessed by the system".
# A dead AF_UNIX socket in %LOCALAPPDATA%\docker-secrets-engine blocks the Secrets Engine. Nothing is deleted:
# the folder is renamed to *.broken-<date> and an empty one is recreated, then Docker Desktop is started again.
# Containers, images and volumes are untouched (no reset, no `down -v`).
$ErrorActionPreference = "Continue"
$stamp = Get-Date -Format "yyyyMMdd-HHmm"
Get-Process "Docker Desktop", "com.docker.backend", "com.docker.build", "docker-agent" -EA SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 5
foreach ($d in @("$env:LOCALAPPDATA\docker-secrets-engine", "$env:LOCALAPPDATA\Docker\run")) {
    if (Test-Path $d) {
        $sock = Get-ChildItem $d -Force -EA SilentlyContinue | ? { $_.Name -match '\.sock$' }
        if ($d -like '*docker-secrets-engine' -or $sock) {
            Rename-Item $d "$(Split-Path $d -Leaf).broken-$stamp"
            New-Item -ItemType Directory $d | Out-Null
            "renamed $d -> $(Split-Path $d -Leaf).broken-$stamp and recreated it empty"
        }
    }
}
$exe = @("$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe", "C:\Program Files\Docker\Docker\Docker Desktop.exe") | ? { Test-Path $_ } | Select-Object -First 1
Start-Process $exe
"Docker Desktop started; wait 1-3 minutes for the engine"
