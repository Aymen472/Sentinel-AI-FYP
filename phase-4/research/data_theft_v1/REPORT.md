# Live data-theft detection, rules 2.2 (2026-12-23)

The frozen Phase 4 model is only read (SHA-256 `82c453fb…b2bd3a91` unchanged; `--mode batch --dry-run` still 30 / 14).
Code: `phase-4/src/data_theft_signals.py`, `live_rules.py`, `run_elk_pipeline.py`. Numbers: `results.json`.

## What was added
| Rule | Windows event | Fires at | ATT&CK |
|---|---|---|---|
| Mass read of protected files | 4663 File System | 20 different files in one clock hour | T1005 |
| Bulk copy to USB storage | 4663 Removable Storage | 10 different files written in one clock hour | T1052.001 |
| Upload command, or packing/copy command that names a protected folder | 4688 | 1 command | T1567 (approximate) |

One rule alone gives an alert (risk 60 or more). A few USB files or a USB drive being plugged in only add 10 points.
Protected folders are listed in `phase-4/config/watched_folders.json`.

## Switch on and undo (administrator)
```powershell
powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\enable_data_theft_audit.ps1
```
Add `-Remove` to undo; this switches the three audit subcategories off. The old audit policy is saved in `phase-4/logs` first.
Switching it on wrote three 4719 events ("audit policy changed", 15:14 UTC). They are our own change, not an attack.

## False-alarm check on stored history
All 4688 events stored for the last 45 days on this PC (430,012 events, 38,214 different commands):
**0 matches, so 0 extra alerts compared with rules 2.1.** 444 of the different commands name curl; none of them matches the upload rule.
- An earlier run had 4 matching events (2 commands). All were wrong: our own script text inside a bash
  here-document, which is not run. The rule now skips here-document bodies, with a unit test. A program started from a
  here-document still writes its own 4688 event. No threshold was changed.
- The file and USB rules could not be checked on history, because Windows did not log 4663 or 6416 before today.
  Their false-alarm rate in normal use is therefore **not known yet**.

## Live test (30 files marked FAKE TEST DATA, 15:17-15:18 UTC, each step scored alone)
| Step | 4663 events | Protected files read | Risk | Alert |
|---|---|---|---|---|
| Create 30 files | 0 | 0 | not scored | no |
| Control: read 5 files | 5 | 5 | 30 | no |
| Copy 30 files with `Copy-Item` | 30 | 30 | 100, high | **yes** (T1005, T1567) |
| `curl -T` of one file to a listener on 127.0.0.1 | 1 | 1 | 65, medium | **yes** (T1567) |

- The copy set off two rules, because the command also names the protected folder. A copy with Explorer has no such command
  and would set off the file-read rule only.
- This was the second attempt. The first one stopped in the copy step at a 20 s Elasticsearch timeout while another job loaded
  the PC. Its control (5 reads, no alert) and its 30 copy events were the same.
- Real alert through the normal 10-minute job: copy finished 15:17:52 UTC, alert stored 15:24:43 UTC, **6 min 51 s** later. Risk 100,
  high, T1005 + T1567 (and T1548.002 for the administrator prompt that switched auditing on). With a run every 10 minutes the
  wait can be about 10 minutes. The alert covers the whole hour, so it includes both attempts and counts 3 commands.

## Limits
- One announced test by the developers on one PC. It shows that the rules work, not a detection rate.
- The thresholds are fixed numbers chosen by hand. A slow thief who takes fewer than 20 files per hour is missed.
- 4663 has no file size, so no data volume is measured.
- Reads through SYSTEM are not counted (antivirus, indexing and backup read everything), so theft through SYSTEM is missed.
- Uploads through a browser or a cloud-sync program are not seen as uploads; only the file reads can be.
- The USB rule has unit tests only. It was **not** tested on a real USB drive.
- Reads are logged only for the listed protected folders.
- The model's database and download inputs are still filled with average values; these rules sit beside the model.
