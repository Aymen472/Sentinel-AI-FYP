# Live file rules on real file use (CLUE-LDS)

28 December 2026. **Result: the live file rules raise far too many false alarms on busy file users, no tested rule set reaches the target, and nothing was changed live.**

## Question

The live insider rules alert on the number of different files a person opens: 20 in one hour, 40 in one day, 60 in 7 days, with a personal limit after 10 days. How often do they alert on real people who do nothing wrong? Until now this was unknown.

## Data

CLUE-LDS, "Cloud-based User Entity Behavior Analytics Log Data Set", https://zenodo.org/record/7119953, licence CC BY 4.0, `clue.zip`, 635,105,552 bytes, MD5 `9e318370f96b68077667e9cdc05f26a5` (matches). It is the log of one organisation's cloud storage, 2017 to 2022, 50,522,931 events. The archive was streamed, not unpacked, and is not in git.

- Used: 18,352,410 `file_accessed` events of **278 named accounts**. The publisher speaks of more than 5,000 users; only these accounts open files under a name. Another 95,169 openings came from public-link visitors, who are known only by an IP address, and were left out.
- 11 accounts that open files around the clock were left out by a rule fixed beforehand (7 in half A, 4 in half B). With them the live rules reach 32.9% (A) and 17.8% (B).

## Method

`protocol.json` (SHA-256 in `protocol.sha256`) was committed before any rate was computed. Accounts were split into halves A and B by a hash of the name. Every day was judged with the same account's earlier days only. The target was at most 0.5% of active user-days with an alert. The data has no known attacks, so theft was **simulated**: each account received each theft type once, on a random active day, on top of its real activity. The fast test program gives the same alerts as the deployed `slow_theft.py` on 60 random users (`phase-4/tests/test_real_file_use_study.py`).

New rules were developed on half A only:

1. 576 settings of the protocol grid: all files or only files not opened in the last 30 days, and limits from a high percentile of the user's own past with a hard cap. **None qualified; the lowest false-alarm rate was 4.39%.**
2. A further idea, added after the first grid failed: files that the user created, wrote or renamed are left out, with much higher caps. **None of 576 qualified; the lowest rate was 1.47%, and that setting catches 1% of the 30-file thefts.**

"Do not go live" was therefore frozen (`freeze.json`) before half B was scored. Half B was scored once: the unchanged live rules, and one research rule set for comparison. That set was picked by hand on half A and had already failed the conditions.

## Result

Table: File rules on real cloud-storage use, half B (144 accounts, 16,243 active user-days). Values in per cent; 95% intervals from 2,000 bootstrap samples of accounts. Detection refers to simulated theft.

| Measure | Live rules (unchanged) | Research rules (not live) |
|---|---|---|
| False alarms per active user-day | **17.0** (12.5 to 22.9) | 12.5 (11.1 to 13.9) |
| Alerts per 1,000 users per working day | 60 (40 to 85) | 45 (34 to 57) |
| 30 files in one hour | 100 (by design) | 86.8 (81.3 to 92.4) |
| 100 files in one hour | 100 (by design) | 91.7 (86.8 to 95.8) |
| 10 files an hour for 6 hours | 95.8 (92.4 to 98.6) | 89.6 (84.0 to 94.4) |
| 15 new files a day for 10 working days | 70.8 (63.2 to 78.5) | 79.9 (73.6 to 86.1) |
| 25 new files a day for 10 working days | 70.8 (63.2 to 78.5) | 82.6 (76.4 to 88.2) |
| 40 new files a day for 10 working days | 100 (by design) | 88.2 (83.3 to 93.1) |

On half A the live rules reached 29.2% (123 accounts, 16,133 user-days). Part of the detection is luck, because some of these days alert without any theft. On half B, among accounts whose attack days were otherwise quiet, the live rules catch 62.2% (15 a day) and 63.8% (25 a day). The median delay is 3 and 2 working days.

## Why it fails

- The hourly rule causes 97% of the alert days on half B (2,676 of 2,767). It has a fixed limit of 20 and no personal limit.
- Large bursts are normal here, probably from sync clients and uploads. On half A, 9.8% of user-days have an hour with 20 or more files the user had not opened in 30 days, 4.0% have 100 or more, and 1.05% have 1,000 or more. **A rule that always alerts at 1,000 such files or fewer is therefore above 0.5% whatever else it does**, and a rule without a hard cap can be taught by a thief.
- A few accounts cause most of the noise: the top 5% of accounts produce 47% of the live alert days on half B. 43% of accounts never alert.

## Why real users exceed the limits (looked at afterwards, half A only)

This was examined after both halves had been scored (`why_A.py`, `why_A.json`). It explains the result and changed nothing.

- **Rule.** The hour rule causes 97.7% of the alert days, the day rule 1.3%, the 7-day rule 1.0%. (A day counts for the first rule that fires, in this order.)
- **Few accounts.** Of 123 accounts, the busiest one (about 1%) causes 14.8% of the alert days and the busiest 12 (about 10%) cause 83.7%. The median account alerts on 4.0% of its days. 45.5% of accounts are at or below 0.5%, and 43.9% never alert.
- **Probably automatic access.** In 85.6% of the 10,015 hours with 20 or more files, at least 20 different files were opened within one minute, which is faster than a person reads. A third of these hours lie outside 07:00 to 19:00, weekend days alert more often (38.5%) than Monday to Friday (28.0%), and the hours alternate between busy and quiet, which looks like jobs that run every two hours. This fits sync clients and scheduled programs, but the log does not name the program, so it is an inference. A thief who copies a folder is just as fast, so speed alone does not clear anyone.
- **The same files again.** 28.5% of user-days have an hour with 20 or more files, but only 9.8% have one with 20 or more files not opened in the last 30 days. Most of these alerts are therefore repeated openings.
- **Many files per burst.** The median such hour has 87 files, and in 52.2% of them all files come from at most two folders. File sizes are not in the log, so "many small files" cannot be checked.

## One protected folder against all files

Every event carries a file path (with names replaced by the publisher), and this test counted **all files a person opens in the whole store**. The live system counts only files inside **one** protected folder. For the hour rule, which causes nearly all alerts, a folder can never hold more of a person's opened files than the whole store, so the same people would have at most as many hour-rule alert days for one folder. In that sense 17% is an upper picture, not the rate of a protected folder.

It is not a strict upper bound for the live rate: a rate per day on which the folder is used has a smaller denominator, the personal limits of the day and week rules would differ, and Windows programs open files differently. The log does not say which folders are confidential. **The rate for a protected folder was not measured, and no lower number is claimed.**

## What this means for the live system

- The file rules suit **a small, rarely used confidential folder**, which is how they are deployed (`D:\Sentinel_Confidential`). They must not be pointed at a general file share or a synchronised folder.
- A file alert is a reason to look, not proof of theft.
- Counting files cannot separate a theft of 30 files from ordinary work on a busy store. Better evidence would be what happens next (upload, archive, USB copy) or marked bait files that nobody needs to open. Neither was tested here.

## Limits

- Cloud storage is not a Windows protected folder. Every file counted here and sync clients open files by themselves, so the rates do not carry over to the live PC, whose own false-alarm rate is still unknown.
- Normal use is assumed; the publisher does not label it. The theft is simulated.
- One organisation, 267 accounts. The halves differ (29.2% and 17.0%), so the rate itself is uncertain.
- The time zone (Vienna) is an assumption.
- Half B is used up. Do not tune on it.

## Files

`extract.py`, `extract_writes.py` (streaming), `engine.py`, `score.py`, `analyse.py` (protocol), `ideas.py`, `ideas_grid.py` (second idea, half A), `why_A.py` (explanation, afterwards), `freeze.json`, `results_B.json`.
