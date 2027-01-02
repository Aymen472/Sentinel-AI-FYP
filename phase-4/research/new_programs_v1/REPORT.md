# New programs without a valid signature (rules 3.0)

Alert only. Nothing is blocked, no model is used or changed, the network AI and its thresholds are untouched.

## Why
The network-only rounds R1 to R14 did not reach their target on unseen malware (last round: 6.20% of malware flows, live rule 5.56%).
These rules watch what programs do on the PC and need no virus name.

## Rules
| Rule | Fires when | Risk |
|---|---|---|
| connect | a program without a valid signature, whose content (SHA-256) is not known, connects to a public address (Sysmon Event 3) | 55, medium |
| startup | a new startup entry (Run key, startup folder, scheduled task, service) starts a program without a valid signature | 55, medium |
| script host | a new startup entry runs PowerShell, wscript, rundll32, python or similar | 50, medium |
| both, or a signature that no longer fits the file | | 85, high |

One alert per program content. Code: `src/new_programs.py`, `src/new_program_job.py`, `src/host_programs.ps1`; step "new programs" in `live_insider_job.py`.
Programs already in use are taken as known: 68 unsigned files from the 4688 history (mostly Git tools). Nobody proved that they are harmless.

## Status
- Startup rules: live, they do not need Sysmon. They compare the startup entries every 10 minutes.
- Connect rule: live since 2027-01-02 12:35 UTC (Sysmon installed, Phase 4 account may read `sentinel-sysmon-*`).

## False alarms, from this PC's own history
`history_count.py`, Event 4688 since 2026-12-07, first 7 days as learning, 20 days counted (including one day without data). Numbers in `history_count.json`.
- 25 unsigned programs started for the first time, on 9 of the 20 days; most are small Git tools.
- 40 more were already deleted when checked now, so their signature is not known. Many are temporary copies of the Visual Studio installer.
- Together 65 in 20 days, about 3 a day, is a rough ceiling for the connect rule on this PC: starting is not connecting, and one content under many
  paths gives one alert. Not covered: a file that changed its content under the same path. The real rate must be counted from now on. First 48 minutes with Sysmon: 26 other programs connected, 0 false alarms.
- The startup rules have no history to replay. Their false alarms must be counted from the day they went live.
- The exception for Store apps (Windows signs the package, not the .exe) was added after looking at this same history, so 25 is not an independent result.

## What it does not see
- Attacks through signed programs or Windows' own tools, scripts run by signed PowerShell or Python, stolen signatures, code injected into another program.
- Attackers already on the PC before the learning, and unsigned programs that were learned as known.
- A startup entry that is added and removed between two runs; other accounts' Run keys; tasks that need admin rights to read;
  services that load only a DLL; WMI and browser extensions.
- Files that cannot be read are counted ("not_judged"), not alerted.
- An administrator can stop Sysmon or this job. Detection takes up to about 10 minutes, longer when the PC is busy (17 minutes in the live test;
  files are checked smallest first, so a very large one can wait longer).
No detection rate is claimed: no real malware was run.

## Live test
See `live_test.json`. `harmless_test.ps1` builds our own unsigned program, adds a scheduled task without a trigger, and in a
second step opens one connection to example.com. Each step gave 1 medium alert. Two builds were used, so the combined high alert was only tested on made-up events.
