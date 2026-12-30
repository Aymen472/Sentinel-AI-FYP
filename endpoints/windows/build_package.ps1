# Builds dist\sentinel-windows-endpoint.zip, the package for other Windows computers. It holds no password and no private key.
param([string]$Server = $env:COMPUTERNAME)  # the name of the Sentinel-AI computer, as in its certificate
$ErrorActionPreference = "Stop"
$p1 = Join-Path $PSScriptRoot "..\..\phase-1\Sentinel AI"
$certs = "$p1\elasticsearch\config\certs\logstash"
$out = Join-Path $PSScriptRoot "dist\sentinel-windows-endpoint"
if (Select-String -Path "$certs\elasticsearch-ca.pem" -Pattern "PRIVATE KEY" -Quiet) { throw "The CA file holds a private key; it must not leave the server." }
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$certs\logstash.crt"
$san = ($cert.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" }).Format($false)
if ($san -notmatch "=$([regex]::Escape($Server))(,|$)") { throw "$Server is not in the server certificate" }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "$p1\winlogbeat-9.5.2\winlogbeat.exe", "$p1\winlogbeat-9.5.2\LICENSE.txt", "$p1\winlogbeat-9.5.2\NOTICE.txt",
    "$PSScriptRoot\install_endpoint.ps1", "$PSScriptRoot\winlogbeat.template.yml", "$PSScriptRoot\README.txt" $out -Force
Copy-Item "$certs\elasticsearch-ca.pem" "$out\server-ca.pem" -Force
Set-Content "$out\server.txt" $Server -Encoding ascii
Compress-Archive "$out\*" "$out.zip" -Force
Get-Item "$out.zip" | Select-Object FullName, Length
