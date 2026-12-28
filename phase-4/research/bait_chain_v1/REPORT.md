# Bait files and read-then-send chain (live insider rules 2.6)

28 December 2026. **Both rules are live. In one announced test on one PC, opening one bait file and sending one of three opened files each raised a high alert. The false-alarm rate in daily use is not known yet.**

## Why

The study of real file use (`../real_file_use_v1/REPORT.md`) showed that counting files cannot separate a small theft from normal work: the live count rules alerted on 17.0% of normal user-days there. Rules 2.6 therefore do not count more files. They ask whether somebody opened a file that nobody needs, and what happened after files were read.

## Rules

Fixed in `protocol.json` before any event was replayed. The frozen model is not used.

| Rule | Alert | Risk |
|---|---|---|
| Bait file | One read of an active bait file by a person account | 85, high |
| Chain | At least 3 different protected files read, from 60 minutes before to 5 minutes after an upload or packing command, or a file written to USB, by the same user | 80, high |

- SYSTEM, service accounts and Windows Search are ignored. Antivirus runs as SYSTEM.
- Both use events that already arrive (4663, 4688). No new administrator rights were needed, and nothing is blocked.
- The chain alert is left out when the hourly alert is already high and already names both halves. When the hourly alert is only medium, the chain alert comes in addition, so one theft can give two alerts.
- Bait files also count as protected files in the older rules.

## Bait files

`src/bait_files_admin.py` made 5 decoys with random names and invented content in the protected folder. It never opens a decoy for reading, so making and rotating them raises no alert. **Names and paths are only in `phase-4/config/bait_files.local.json`, which git ignores.** Commands: `status` (counts), `show` (paths), `rotate`, `remove`. A decoy that somebody edited is reported and not deleted.

## Results

Table: Rules 2.6, announced live test of 28 December 2026 (UTC), fake files only, alerts from the normal 10-minute job.

| Step | Time | Result |
|---|---|---|
| Control: 3 normal fake files opened | 12:47:06 to 12:47:12 | no bait alert, no chain alert after a full scheduled run (12:54:34) |
| 1 bait file opened | 12:54:46 | **high, risk 85, after 597 s** |
| 3 fake files opened, 1 sent with curl to 127.0.0.1 | 14:00:05 to 14:00:11 | **high, risk 80, after 272 s**; the hourly rule alone gave medium, 65 |

The delay depends on where in the 10-minute cycle the action falls.

**Replay of stored events**, 23 December 15:14 to 28 December 12:46 UTC, before any bait file existed. These are occasions on which a bait file could have been opened, not hits.

| | Announced tests | All other time |
|---|---|---|
| Hours in which a person account read protected files | 4 (15 to 30 files each) | 2 (1 file and 75 files) |
| Chain alerts | 1 (the upload test of 23 December) | 0 |

Both other occasions came from the program `find`, not from a person reading. The one of 28 December was a mistake during this work: the `find` of Git Bash opens every file it lists, so listing the folder counted as 75 reads and raised a medium alert of rules 2.2. It stays in the false-alarm count. **With the bait files in place, such a listing would raise a high bait alert.**

**Chance to hit a bait file.** Calculation for a thief who picks files at random, not a measurement: 1 - C(N-k, m) / C(N, m).

| Files in the folder (N), bait files (k) | 1 file taken | 3 | 5 | 10 | 20 | 40 |
|---|---|---|---|---|---|---|
| 80, 5 | 6.2% | 17.8% | 28.2% | 49.7% | 77.3% | 97.3% |
| 80, 10 | 12.5% | 33.4% | 49.7% | 75.9% | 95.4% | 99.9% |
| 200, 5 | 2.5% | 7.4% | 12.0% | 22.8% | 41.3% | 67.6% |
| 1000, 5 | 0.5% | 1.5% | 2.5% | 4.9% | 9.6% | 18.5% |

A thief who copies the whole folder always hits one. A thief who knows which file they want probably does not.

## Limits

- **The false-alarm rate in daily use is unknown.** The folder holds only our fake test files and the decoys, and nobody works in it. `../slow_theft_v1/false_alarm_report.py` now covers both rules and can be run again at any time.
- One PC, one person, one test of each rule. The USB half of the chain was tested only with made-up events, not with a real drive.
- Next to files named `FAKE_...` the decoys are easy to tell apart. They become believable only among real documents.
- This code is public, including the word lists for the names. Somebody who reads it, or an administrator who opens the local list, can avoid the decoys.
- Backup or listing programs that run in a person's name and open files will raise the bait alert.
- The chain rule misses a theft of 1 or 2 files, a wait of more than an hour, and uploads through a browser.

## Files

`src/bait_files.py`, `src/bait_files_admin.py`, `src/slow_theft_job.py`, `tests/test_bait_files.py`; here `live_test.py`, `live_test.json`, `measure.py`, `results.json`.
