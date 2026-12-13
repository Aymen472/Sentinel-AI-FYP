# OTRF Security-Datasets replay through the Phase 4 live-signal path (research, dry-run)

Date: 2026-12-12. Script: `replay_otrf.py`. Raw per-session output: `results.json` and `out/*.jsonl`.

## What was run
- 9 Windows host datasets from the official OTRF/Security-Datasets GitHub (`datasets/atomic/windows/`, ≈3.8 MB),
  stored in `data/` as untrusted data (parsed as JSON lines only; Defender quarantined none).
- Each dataset was fed to the **unchanged production code**: `run_elk_pipeline.main()` in
  `--mode live-windows --dry-run`. Only the ES search call is replaced (it returns the OTRF events shaped like
  Winlogbeat hits). The bulk-write function is replaced by a stub that would fail the run if called. It was never
  called, and each dataset made exactly one (stubbed) search request.
- Like the live query, only the newest 2,000 events per run are used (5 of 9 datasets were truncated to 2,000).
- Frozen bundle SHA-256 was the same before and after (`82c453fb…2eb2bd3a91`).

## Results

| Dataset | Events (fed) | Sessions | Alerts | Alerts with an attack signal* | Highest risk |
|---|---|---|---|---|---|
| credential_access / empire_mimikatz_logonpasswords | 6,026 (2,000) | 4 | 4 | 1 (1,255 suspicious PowerShell) | 94.78 high |
| credential_access / psh_lsass_memory_dump_comsvcs | 184 | 2 | 0 | 0 | 23.72 |
| credential_access / cmd_sam_copy_esentutl | 915 | 4 | 0 | 0 | 7.22 |
| credential_access / rdp_interactive_taskmanager_lsass_dump | 5,489 (2,000) | 6 | 0 | 0 | 51.58 (no alert) |
| lateral_movement / empire_psexec_dcerpc_tcp_svcctl | 4,348 (2,000) | 5 | 5 | 3 (115/195/132 suspicious PowerShell) | 100.0 high |
| lateral_movement / covenant_psremoting_command | 4,284 (2,000) | 6 | 6 | 0 | 68.5 medium |
| lateral_movement / schtask_create | 1,041 | 4 | 0 | 0 | 15.07 |
| defense_evasion / empire_wmic_add_user_backdoor | 12,278 (2,000) | 5 | 5 | 1 (50 suspicious PowerShell) | 92.68 high |
| persistence / empire_schtasks_creation_standard_user | 1,297 | 4 | 0 | 0 (371 suspicious PS, risk 42.22 < 45) | 42.22 low |
| **Total** | | **40** | **20** | **5** | |

\* Attack signal = one of the live path's Windows-signal rules fired (suspicious PowerShell markers, ≥3 × 4625,
≥20 × 4672). The other 15 alerts were driven only by the frozen model (isolation-forest anomaly and "unusual login
hour vs user baseline") on users the model has never seen.

## Honest reading
1. **Clear detections: 3 of 9 datasets** (mimikatz, Empire psexec, Empire WMIC backdoor). All five high-severity
   alerts are Empire/mimikatz PowerShell activity caught by the marker rule (encoded / mimikatz strings), on the right host.
2. **Most alerts are not attack-specific.** 15 of the 20 alerts are low/medium and also fire on accounts with no
   attack events (e.g. every account in the PS-remoting dataset). The model sees unfamiliar users and a login hour
   unlike its synthetic baseline. With no benign OTRF control set, these must be counted as likely false positives,
   not detections.
3. **Misses:** LSASS dump via comsvcs, SAM copy with esentutl, RDP + Task-Manager LSASS dump, and scheduled-task
   creation produced no alert. The live path has no rule for Sysmon 10 (LSASS access), 4698 (task created), 7045
   (service installed) or 4720 (user created). Process creation (4688) is only counted, not scored.
4. **Threshold gap:** the standard-user schtasks dataset had 371 suspicious PowerShell events, but its risk was 42.22.
   The +35 PowerShell boost on a low base score stays under the 45 alert line.
5. **Artefact:** events whose account is SYSTEM, a machine account (`…$`) or empty are attributed by the production
   code to the local operator name (`IT STOCK` on this PC). That is the live path's documented fallback, not OTRF data.
6. Login hour is computed in this PC's local time zone (UTC+5), exactly as in live mode.

## What this means for the viva
- The Phase 4 live path does catch noisy PowerShell-based credential theft and lateral movement on real attack logs.
- It does **not** catch quieter host-level credential access (LSASS dump, SAM copy) or persistence (scheduled tasks,
  new accounts). These are concrete, honest gaps.
- Possible improvements (not done, the frozen model is untouched): signal rules for Sysmon 10 targeting lsass.exe,
  4698/7045/4720, and letting a strong rule alone reach the alert line. These belong in the rule layer, not in the model.
