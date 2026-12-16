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
