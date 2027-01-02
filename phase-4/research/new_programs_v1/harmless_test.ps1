# Harmless test for rules 3.0. Builds a tiny unsigned program of our own; it opens one connection to example.com and ends.
#   -Step startup : adds a scheduled task WITHOUT a trigger that points to it (it never runs by itself)
#   -Step connect : runs the program once (needs Sysmon for the alert)
#   -Step clean   : removes the task and the program
param([Parameter(Mandatory)][ValidateSet("startup", "connect", "clean")][string]$Step)
$ErrorActionPreference = "Stop"
$dir = "D:\Sentinel_AI_Project\phase-4\logs\new_program_test"
$exe, $task = "$dir\sentinel_harmless_test.exe", "Sentinel-AI Harmless Test"
if ($Step -eq "clean") {
    Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe }
    "removed"; return
}
if (-not (Test-Path -LiteralPath $exe)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    # the build time makes the content new each time
    Add-Type -OutputAssembly $exe -OutputType ConsoleApplication -TypeDefinition @"
public static class P { public static void Main() {
  System.Console.WriteLine("Sentinel-AI harmless test, built $(Get-Date -Format o)");
  using (var c = new System.Net.Sockets.TcpClient()) { c.Connect("example.com", 443); System.Console.WriteLine("connected: " + c.Connected); } } }
"@
}
"signature: " + (Get-AuthenticodeSignature -LiteralPath $exe).Status
if ($Step -eq "connect") { & $exe; return }
Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute $exe) -Description "Harmless test of Sentinel-AI, no trigger" | Select-Object TaskName, State
