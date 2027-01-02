# Read-only helper of new_program_job.py. Changes nothing on the PC.
#   -Mode signatures : reads a JSON list of file paths from -InFile, writes [{path, status, signer}] to -OutFile.
#                      Big files take long: after -MaxSeconds no further file is started, the caller asks again for the rest.
#   -Mode tasks      : writes scheduled task programs and startup-folder entries as [{place, name, command}] to -OutFile
param([Parameter(Mandatory)][ValidateSet("signatures", "tasks")][string]$Mode, [string]$InFile, [Parameter(Mandatory)][string]$OutFile,
      [int]$MaxSeconds = 30)
$ErrorActionPreference = "Stop"
$clock = [Diagnostics.Stopwatch]::StartNew()
$rows = New-Object System.Collections.ArrayList
if ($Mode -eq "signatures") {
    $files = Get-Content -Raw -Encoding UTF8 -LiteralPath $InFile | ConvertFrom-Json  # assigned first: PowerShell 5.1 passes the list on as one object
    foreach ($p in $files) {
        if ($clock.Elapsed.TotalSeconds -gt $MaxSeconds) { break }
        $status, $signer = "Unreadable", ""
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $p
            $status = [string]$s.Status
            if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
        } catch { if (-not (Test-Path -LiteralPath $p)) { $status = "Missing" } }
        [void]$rows.Add([pscustomobject]@{ path = $p; status = $status; signer = $signer })
    }
} else {
    foreach ($t in Get-ScheduledTask) {
        foreach ($a in @($t.Actions | Where-Object { $_.CimClass.CimClassName -eq "MSFT_TaskExecAction" })) {
            [void]$rows.Add([pscustomobject]@{ place = "scheduled task"; name = $t.TaskPath + $t.TaskName; command = ('"{0}" {1}' -f ([string]$a.Execute).Trim('"'), $a.Arguments).Trim() })
        }
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($d in [Environment]::GetFolderPath("Startup"), [Environment]::GetFolderPath("CommonStartup")) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $d -File -Force | Where-Object Name -ne "desktop.ini") {
            $cmd = '"{0}"' -f $f.FullName
            if ($f.Extension -eq ".lnk") { $l = $shell.CreateShortcut($f.FullName); $cmd = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments).Trim() }
            [void]$rows.Add([pscustomobject]@{ place = "startup folder"; name = $f.Name; command = $cmd })
        }
    }
}
[IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject $rows.ToArray() -Compress -Depth 3))
