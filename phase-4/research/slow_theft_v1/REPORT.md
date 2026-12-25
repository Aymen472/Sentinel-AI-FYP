# Slow data theft and own-past profile, rules 2.3 (2026-12-26)

The frozen Phase 4 model is only read (SHA-256 `82c453fb…b2bd3a91` unchanged; `--mode batch --dry-run` still 30 / 14).
All limits were written to `protocol.json` (hash in `protocol.sha256`) before any result was seen, and none was changed afterwards.
Code: `phase-4/src/slow_theft.py` (rules), `slow_theft_job.py` (reads and writes), `live_insider_job.py` (schedule). Numbers: `results.json`.

## What was added
| Rule | Fires at | Risk | ATT&CK |
|---|---|---|---|
| Slow read of protected files, one local day | 40 different files, counting only hours below 20 | 60, medium | T1005 |
| The same over 7 days | 60 different files, at least 5 of them new that day | 60, medium | T1005 |
| Slow copy to USB, one day / 7 days | 15 / 25 different files, counting only hours below 10 | 60, medium | T1052.001 |
| Read and USB rule on the same day | both | 75, high | both |
| Completed day or week against the user's own past | 2 of 4 groups unusual (time, commands, privilege, failed logons) | 50, medium | approximate |

- A user with at least 10 earlier days of file activity gets an own limit: 1.5 x the highest earlier day without an alert, never
  below the fixed limit and never above 3 x the fixed limit.
- One unusual group alone is only stored locally. The profile needs 10 earlier days, the week version 3 earlier weeks.
- One document per user and day, so the 10-minute job updates one alert and does not make new ones.
- The own-past baseline now refreshes itself once a day after midnight. Before, it was only refreshed by hand.

## False alarms on this PC
Since file auditing began (23 Dec 15:14 UTC), our announced tests left out:

| Rule | Alerts | Out of | Upper 95% bound |
|---|---|---|---|
| Hourly file, USB and upload rules | 0 | 16 user-hours | 19% |
| Day and week rules, read and USB | 0 | 4 user-days | 75% |
| Own-past profile, days since 30 Nov | 0 (3 days had one unusual group) | 15 days that could be judged | 20% |
| Own-past profile, weeks | - | 0 (needs 3 earlier weeks) | - |

**This proves very little.** In this time nobody used the protected folder normally and nothing was written to a USB drive, so the
file and USB rules had nothing to judge. Run `false_alarm_report.py` again after days of normal use.

## CERT r4.2 (synthetic, 1000 users, copies to removable media)
Users split into two fixed halves. "Caught" means an alert between the insider's first and last malicious day.

| Rule | Half | False alarms per normal user-day | Alerts per 1000 users per weekday | Insiders caught (scenario 1 / 2 / 3) |
|---|---|---|---|---|
| USB hour rule (10 files, rules 2.2) | A | 2.19% | 21.1 | 2/15, 0/15, 0/5 |
| | B | 1.99% | 18.7 | 3/15, 1/15, 0/5 |
| Slow USB rules (day + week) | A | 2.51% | 24.1 | 0/15, 0/15, 1/5 |
| | B | 2.40% | 22.5 | 0/15, 0/15, 1/5 |
| Slow USB rules without the own limit | A | 4.99% | 47.9 | 0/15, 6/15, 2/5 |
| | B | 4.41% | 41.3 | 0/15, 7/15, 1/5 |

**This is a poor result.** The slow USB rules catch 2 of 70 insiders and raise about 22 to 24 alerts per 1000 users per weekday.
- CERT insiders copy few files: 104 copies on 85 malicious days in scenario 1. Many normal CERT users copy far more. A file count cannot
  separate them.
- The own limit halves the false alarms, but it also hides most of the scenario 2 insiders, because they raise their own normal first.
- The protocol asked for tuning on half A. Of 42 limit pairs, those within 0.5% false alarms caught nobody; the selected pair (60 / 150) had
  no alert on A and one on B, a false one. **The live limits were therefore not changed.**
- CERT has no protected folder, so the file-read rules could not be tested on it.

## Live test (26 Dec 2026, announced, fake files only)
`live_test.py` read 45 fake files in a new subfolder of the watched folder, in three clock hours. Every hour stayed under the hourly
limit of 20 files, and the normal 10-minute job did the scoring.

| Batch (local time) | Files read, sum | Day alert |
|---|---|---|
| 1, 00:12 | 15 | none yet (checked before batch 2) |
| 2, 01:08 | 30 | none yet (checked before batch 3) |
| 3, 02:08 | 45 | **risk 60, medium**, in Elasticsearch `347 s` after the last read |

Reason in the alert: "Slow read of protected files (Event 4663: 45 different files in one day, limit 40)", ATT&CK T1005.
This is one test, with our own files, of a rule whose limit we knew. It shows that the chain works, not how often a real thief is caught.
The daily baseline refresh after midnight also ran by itself.

## Also fixed
On 25 Dec the PC ran out of memory and one scoring run waited for Elasticsearch until Task Scheduler ended it, which left a lock that
stops scoring for up to 30 minutes. Each step now has its own time limit, and a lock of a dead run is taken over at once.

## Limits
- The rules see only the folders in `config/watched_folders.json`, and no data volume, only numbers of files.
- A thief who stays below 60 files in 7 days is still missed. So is one who first raises the own limit, up to 3 x the fixed limit.
- The week rule and the profile alerts have unit tests with replayed events only; they were not tested live.
- USB rules were not tested on a real USB drive.
- The profile floors were set by hand and seen on one PC only.
