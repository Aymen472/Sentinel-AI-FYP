# Live insider scoring: an alert was lost on a re-run (2026-12-19)

## What happened
The live job scores each clock hour again every 10 minutes and keeps one document per user and hour. For the hour 07:00 UTC:

| Run | Result | Source |
|---|---|---|
| 07:00-07:34 | risk 85.07, HIGH, alert | job log, CASE-20261219-14D28E |
| 07:00-07:44 | HIGH, alert | job log |
| 07:00-07:54 and later | severity none, no alert (final document: 15.07) | job log, `sentinel-insider-alerts` |

## Cause
1. **Only the newest 10,000 events of the hour were read.** This hour has 32,098 stored events (31,501 without duplicates). The last run saw 9,899 of them, covering 16 minutes; the events behind the alert (07:29-07:30) were no longer in view.
2. **The later, lower result replaced the alert**, because the document ID is user + hour.

This is the only hour above 10,000 events in the 45 days before the fix, so no other stored hour was cut off.

## Fix (`phase-4/src/run_elk_pipeline.py`)
- All events of the window are read, page by page. `sentinel.events_complete` says whether that worked.
- A stored alert is not replaced by a lower score; the lower one is kept beside it as `sentinel.last_rescore`. A higher score still replaces it. Keeping simply the first result would be wrong here: the first run of an hour sees only its first minutes.
- A write fails instead of overwriting when another run changed the document in between.
- The frozen model, the rules and the thresholds are unchanged.

## Check
- Dry run of 07:00-08:00: old code 15.07 / none, new code **85.07 / HIGH / alert**. The hours 12:00 and 16:00 (under 10,000 events) score the same with both.
- `--mode batch --dry-run`: 30 scored, 14 alerts. Tests: `phase-4/tests/test_live_indexing.py` (6).
- The scheduled run at 17:44 UTC wrote with the new code without errors.

## The 07:34 document was not restored
The case, e-mail and job log keep its time, risk, severity and ATT&CK tag, but not its reasons, features or event counts, so the original cannot be rebuilt from them. The index still shows 15.07 for that hour. The 85.07 above is a new calculation from the stored Windows events, not the old document.

## The alert itself was a false alarm
The "credential dumping" hits were the developer's own AI assistant (Claude Code) searching the project's detection rules: the search text contained words such as `procdump` and `lsass`. The rule reads command text and cannot tell a search from an attack. This is not changed here. Because alerts now stay for the hour, such false alarms stay visible too and need an analyst to close them.
