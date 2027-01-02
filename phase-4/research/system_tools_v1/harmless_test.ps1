# Harmless test for rules 3.1. Everything stays in one folder below phase-4\logs and is removed at the end.
$ErrorActionPreference = "Stop"
$dir = "D:\Sentinel_AI_Project\phase-4\logs\system_tools_test"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
try {
    (Get-Date).ToUniversalTime().ToString("o")
    # command: certutil decodes a text file of our own
    [IO.File]::WriteAllText("$dir\in.txt", [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("Sentinel-AI harmless test")))
    & "$env:SystemRoot\System32\certutil.exe" -f -decode "$dir\in.txt" "$dir\out.txt" | Select-Object -Last 1
    # child: a small program of our own, named like Word, starts cmd.exe which prints the Windows version
    Add-Type -OutputAssembly "$dir\winword.exe" -OutputType ConsoleApplication -TypeDefinition @"
public static class W { public static void Main() {
  var i = new System.Diagnostics.ProcessStartInfo(System.Environment.SystemDirectory + "\\cmd.exe", "/c ver"); i.UseShellExecute = false;
  System.Diagnostics.Process.Start(i).WaitForExit(); } }
"@
    & "$dir\winword.exe"
    # renamed (test stage): a copy of cmd.exe under another name
    Copy-Item "$env:SystemRoot\System32\cmd.exe" "$dir\sentinel_renamed_tool.exe"
    & "$dir\sentinel_renamed_tool.exe" /c ver
    # ps_net (test stage): PowerShell opens one page
    "example.com: " + (Invoke-WebRequest -UseBasicParsing https://example.com).StatusCode
} finally { Remove-Item -LiteralPath $dir -Recurse -Force }
