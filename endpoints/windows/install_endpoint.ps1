# Adds this Windows computer to Sentinel-AI. Run as Administrator from the unpacked package folder.
#   .\install_endpoint.ps1 -TestOnly             only check the settings and the encrypted connection; changes nothing
#   .\install_endpoint.ps1                       install
#   .\install_endpoint.ps1 -Address 192.168.1.20 when the name of the Sentinel-AI computer is not found in the network
#   .\install_endpoint.ps1 -Uninstall            remove everything that this script added
# It sends Windows logs only. It opens no port on this computer and holds no password.
param([string]$Address, [switch]$TestOnly, [switch]$Uninstall)
$ErrorActionPreference = "Stop"
$name = "sentinel-winlogbeat"
$target = Join-Path $env:ProgramFiles "Sentinel-AI Endpoint"
$data = Join-Path $env:ProgramData "Sentinel-AI Endpoint"
$hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$mark = "# added by Sentinel-AI"
$server = (Get-Content "$PSScriptRoot\server.txt" -Raw).Trim()   # the name in the server's certificate; it is always checked
if ($Address -and -not ($Address -as [Net.IPAddress])) { throw "-Address needs an address like 192.168.1.20" }

function New-Config([string]$Folder, [string]$DataFolder) {
    (Get-Content "$PSScriptRoot\winlogbeat.template.yml" -Raw).Replace("@SERVER@", $server).
        Replace("@HOME@", $Folder.Replace("\", "/")).Replace("@DATA@", $DataFolder.Replace("\", "/"))
}
function Invoke-Collector([string]$What, [string]$Exe, [string]$Config, [string]$Folder, [string]$DataFolder) {
    $ErrorActionPreference = "Continue"   # the collector writes its messages to the error stream
    $out = & $Exe test $What -c $Config --path.home $Folder --path.data $DataFolder 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "  $_" }
    if ($code) { throw "The $What check failed." }
}
function Test-Server([string]$To) {
    # The certificate must carry the server's name and be signed by the CA in this package. Anything else is refused.
    $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$PSScriptRoot\server-ca.pem"
    $check = {
        param($s, $cert, $chain, $errors)
        if ($null -eq $cert -or ($errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)) { return $false }
        $c = New-Object Security.Cryptography.X509Certificates.X509Chain
        $c.ChainPolicy.RevocationMode = "NoCheck"   # a private CA publishes no revocation list
        $c.ChainPolicy.VerificationFlags = "AllowUnknownCertificateAuthority"
        [void]$c.ChainPolicy.ExtraStore.Add($ca)
        $ok = $c.Build((New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cert))
        return $ok -and $c.ChainElements.Count -gt 1 -and $c.ChainElements[$c.ChainElements.Count - 1].Certificate.Thumbprint -eq $ca.Thumbprint
    }.GetNewClosure()
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        if (-not $tcp.ConnectAsync($To, 5044).Wait(8000)) { throw "no answer within 8 seconds" }
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, [Net.Security.RemoteCertificateValidationCallback]$check)
        $ssl.AuthenticateAsClient($server, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        Write-Host "OK    encrypted connection to $server at $To, $($ssl.SslProtocol)"
    } catch {
        throw "No verified connection to $server at ${To}: $($_.Exception.GetBaseException().Message) Is the Sentinel-AI computer on and in the same network? Try -Address with its network address."
    } finally { $tcp.Dispose() }
}
function Remove-HostsLine {
    $lines = [IO.File]::ReadAllLines($hostsFile)
    $keep = @($lines | Where-Object { -not $_.EndsWith($mark) })
    if ($keep.Count -ne $lines.Count) { [IO.File]::WriteAllLines($hostsFile, [string[]]$keep) }
}

if ($TestOnly) {
    $tmp = Join-Path $env:TEMP ("sentinel-endpoint-test-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        [IO.File]::WriteAllText("$tmp\winlogbeat.yml", (New-Config $PSScriptRoot $tmp))
        Invoke-Collector "config" "$PSScriptRoot\winlogbeat.exe" "$tmp\winlogbeat.yml" $PSScriptRoot $tmp
        Test-Server $(if ($Address) { $Address } else { $server })
    } finally { Remove-Item $tmp -Recurse -Force }
    Write-Host "RESULT: OK (nothing was installed)"; exit 0
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Open PowerShell as Administrator and run this again." }
if ($Uninstall) {
    if (Get-Service $name -ErrorAction SilentlyContinue) { Stop-Service $name -Force; sc.exe delete $name | Out-Null; Start-Sleep 2 }
    foreach ($d in $target, $data) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
    Remove-HostsLine
    Write-Host "RESULT: OK, the log collector was removed"; exit 0
}
if (Get-Service winlogbeat -ErrorAction SilentlyContinue) { throw "This computer already has a Winlogbeat service, so it was left unchanged." }
Test-Server $(if ($Address) { $Address } else { $server })
if (Get-Service $name -ErrorAction SilentlyContinue) { Stop-Service $name -Force; sc.exe delete $name | Out-Null; Start-Sleep 2 }
if ($Address) { Remove-HostsLine; [IO.File]::AppendAllText($hostsFile, "`r`n$Address $server $mark`r`n") }

New-Item -ItemType Directory -Force $target, $data | Out-Null
Copy-Item "$PSScriptRoot\winlogbeat.exe", "$PSScriptRoot\LICENSE.txt", "$PSScriptRoot\NOTICE.txt", "$PSScriptRoot\server-ca.pem" $target -Force
[IO.File]::WriteAllText("$target\winlogbeat.yml", (New-Config $target $data))
foreach ($what in "config", "output") { Invoke-Collector $what "$target\winlogbeat.exe" "$target\winlogbeat.yml" $target $data }
New-Service -Name $name -DisplayName "Sentinel-AI log collector" -StartupType Automatic `
    -BinaryPathName "`"$target\winlogbeat.exe`" --environment=windows_service -c `"$target\winlogbeat.yml`" --path.home `"$target`" --path.data `"$data`"" | Out-Null
Start-Service $name
Start-Sleep 5
if ((Get-Service $name).Status -ne "Running") { throw "The log collector did not stay running. See $data\logs." }
Write-Host "RESULT: OK. $env:COMPUTERNAME should appear on the dashboard under Endpoints in a few minutes."
