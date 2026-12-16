# Live insider session, 2026-12-16 (controlled test on DESKTOP-839O98J)

Window: **11:45:22-11:54:00 UTC**. Operator: the project owner, on their own PC. Scoring: `run_elk_pipeline.py --mode live-windows --hours 1`
right after the session; frozen Phase 4 bundle SHA-256 unchanged before/after. Data: `live_session_results.json`.

| Step | Logged in Elasticsearch? | Caught by Phase 4? |
|---|---|---|
| 5x `runas` with a wrong password | Yes: 5x 4688 + **5x 4625** (sentinel_test) | **Yes: HIGH alert, risk 81.33** (ML 99.42, baseline 45) |
| `powershell -EncodedCommand ...` | Yes: 4688 with the full command line | **No** |
| Recon (`whoami /priv`, `/groups`, `net localgroup administrators`, `systeminfo`, `ipconfig /all`) | Yes: 4688 each (`net user` not seen) | **No** |
| Run as administrator, then exit | Yes: 4688 with TokenElevationTypeFull (high integrity) | **No** |

**Alert (sentinel-insider-alerts):** user `DESKTOP-839O98J\sentinel_test`, risk **81.33**, severity **high**, threshold 57.5. Reasons:
isolation_forest_anomaly (99.4/100), failed_logins_spike (6.81 vs 2.89), repeated Windows logon failures (Event 4625: 5).
MITRE: T1110 Brute Force. The operator account `IT STOCK` scored 16.38 (no alert).

## Honest reading
- **1 of 4 behaviours caught.** Credential brute force is detected well.
- Encoded PowerShell, recon commands and elevation **are visible in the SIEM** (4688 with command lines) but the live Phase 4 path does not score them:
  - its `suspicious_ps` marker check reads only the *Windows PowerShell* channel, and **no events from that channel are in ES** (Winlogbeat channel not arriving);
  - 4688 command lines are counted (`proc_4688`) but not inspected; elevation type is not a feature.
- These are gaps in the live feature/rule layer, not in the frozen model. Fix candidates: inspect 4688 command lines for the same markers
  plus a recon-command list, add an elevation signal, and repair the PowerShell channel shipping. They need a code change and a re-test.

## Fix, same day (rule layer only; frozen model untouched)
`phase-4/src/windows_cmdline_signals.py` (+ `phase-4/tests/test_windows_cmdline_signals.py`, 5/5) adds three 4688 signals to
`run_elk_pipeline.py --mode live-windows`:
- **Encoded / malicious PowerShell**: the `-EncodedCommand` payload is decoded and checked for attack signatures
  (mimikatz, the demo marker, Defender exclusions, download + execute, or encoded + hidden window). Encoding alone and
  Invoke-Expression alone are NOT counted: this PC launches ~570 encoded PowerShell commands in 3 days from the Claude Code
  agent, and the project's own daily `collect_windows_policy.ps1` runs hidden. +35 (existing boost).
- **Recon burst**: >= 3 kinds of discovery commands (whoami /priv|/groups|/all, net user, net (local)group, systeminfo,
  ipconfig /all, nltest, quser) in the window: +25, MITRE T1033/T1082.
- **UAC elevation** of an interactive shell (powershell/cmd/pwsh/wt/mmc/regedit, full token, high integrity): +10, MITRE T1548.002.
- Attribution fixed: logon events use the target account; 4688 and other events use the acting (subject) account, so
  4798/4799 enumeration no longer creates sessions for Guest/DefaultAccount/Administrator.
- Query size 2,000 -> 10,000 events (a busy hour has ~2,000 process events).

**False-positive check, 3 days of real data (71,513 Event 4688):** the PowerShell rule fires once (this session's
encoded command); the recon rule fires in one hour (this session); elevation 4 times, all user-initiated
(this session, and the admin PowerShell used for the pktmon test).

**Re-scoring this session (dry run, same events):** `IT STOCK` -> HIGH alert with reasons "Suspicious PowerShell execution
signature (1)", "Burst of discovery commands (5 kinds)", "Process elevated (UAC)", MITRE T1059.001, T1033, T1548.002;
`sentinel_test` unchanged (HIGH, 81.33, T1110). So **4 of 4 behaviours are now flagged**. Caveat: the operator's risk is
capped at 100 and also includes pre-existing signals (IF anomaly, 4672 volume), so a fresh re-test is the fair measurement.
`--mode batch --dry-run` stays 30 scored / 14 alerts; frozen bundle SHA-256 unchanged; verify 20261216T124411Z FAIL=0.
