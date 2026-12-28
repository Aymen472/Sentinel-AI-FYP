# Files read by browsers, messengers, mail and sync programs (live insider rules 2.7)

28 December 2026. **The rule is live. In one announced test on one PC, uploading one fake docx through a browser raised a high alert. A pdf that was only viewed raised a medium alert, and in Event 4663 a view looks the same as an upload. The false-alarm rate in daily use is not known.**

## Why

Rules 2.6 missed two things named in their report: uploads through a browser, and thefts of only 1 or 2 files. When somebody attaches a file, the browser, messenger, mail or sync program reads it itself, and Event 4663 already names that program. So one file is enough, and no new logging or administrator right is needed.

## Rule

Fixed in `protocol.json` (SHA-256 in `protocol.sha256`) and committed before the replay and the live test. The frozen model is not used.

| A listed program reads a protected file | Alert text | One file | 3 or more within 10 minutes |
|---|---|---|---|
| Type it cannot display (docx, xlsx, zip, no extension) | attached or uploaded | 80, high | 90, high |
| Type it can display (pdf, pictures, text, html in a browser) | opened or uploaded | 50, medium | 65, medium |

- Programs and types are in `phase-4/config/upload_programs.json`, compared by exact program name. One alert per user and clock hour, ATT&CK T1567 (approximate).
- Ignored: SYSTEM and service accounts, Windows Search, unfinished downloads, and bait files, which already raise a high alert of rules 2.6.
- One addition was made to the protocol before any test: opening a subfolder is logged like reading a file, so names that are folders are ignored.

## Results

**Replay**, 23 December 15:00 to 28 December 14:42 UTC: all 392 stored events (Event 4663) name their program. None of the programs was a browser, messenger, mail or sync program, so the rule gave 0 alerts, in announced tests and outside them.

Table: Rules 2.7, announced live test of 28 December 2026 (UTC), fake files only, alerts from the normal 10-minute job.

| Step | Time | Logged by Windows | Result |
|---|---|---|---|
| Control: PowerShell reads 1 docx | 14:44:48 | PowerShell 1 read, antivirus 3 reads | no alert |
| 1 pdf only viewed in the browser | 14:55:08 | `chrome.exe`, 1 read | medium, risk 50, after 911 s |
| 1 docx uploaded through a file input to 127.0.0.1 | 15:11:06 | `chrome.exe`, 1 read | **high, risk 80, after 208 s** |
| Folder listing in the browser, then a docx saved from the browser into the folder | 16:00:13 | `chrome.exe`, 4 folder opens, no file read | no alert |

- The 911 s came from load: other work kept the PC busy, one scoring step timed out and the next one was slow.
- Without the addition about folders, the 4 folder opens would have been a false alarm.
- The browser was Chrome 159 with a new temporary profile, in a normal window, with every address except 127.0.0.1 blocked.

`../slow_theft_v1/false_alarm_report.py` now covers this rule: 0 alerts in 61 active user-hours outside the tests. That proves little, because nobody used a browser on this folder in that time.

## Limits

- One test per case on one PC. This is not a detection rate.
- **Uploading a pdf, a picture or a text file gives only a medium alert**, because Windows logs the same event as for viewing it. Viewing such files in a browser gives the same medium alert, so a team that does this daily will see many.
- The file input was filled by a test program, not by hand through the Windows file dialog. Whether the dialog itself makes the browser read files, for example for a preview, is not tested.
- Only Chrome was tested. The other browsers, messengers, mail and sync programs are covered by unit tests with made-up events only.
- Copying the file out of the folder first, packing it, or renaming the program avoids this rule. Programs that are not in the list are not seen.
- A sync program that is set to back up the protected folder will raise high alerts.
- The alert says a program that can send files has read one. It does not prove that the file left the PC. Nothing is blocked.

## Files

`src/upload_programs.py`, `src/slow_theft_job.py`, `config/upload_programs.json`, `tests/test_upload_programs.py`; here `live_test.py`, `browser_step.mjs`, `live_test.json`, `measure.py`, `results.json`.
