# Citizen database access monitoring (demo)

A PostgreSQL test database with 5,000 **made-up** people, and a monitor that reads its log and raises alerts.
It is not NADRA, holds no real data and is reachable from this PC only (127.0.0.1:55432).
Taken from the group member's repository (Umair1103/Sentinel-AI, commit b0b8500) and adapted.

```
python db-monitor/setup_db.py              start the database, make random passwords (db-monitor/secrets, not in git)
python db-monitor/demo_activity.py normal  the counter application looks up 10 people
python db-monitor/demo_activity.py attack  bulk read, export, refused access, wrong passwords, rights change, log change
python db-monitor/db_monitor.py            read the new log lines and store the findings
```
Use the Phase 4 Python (`phase-4\.venv-phase4\Scripts\python.exe`). Nothing runs on a schedule.
Before the first run: `python scripts/es_least_privilege.py --only sentinel_db_monitor` (an account that can write only these two indices).

Alerts go to `sentinel-db-alerts`, access events to `sentinel-db-access-*`. The dashboard shows them in the tab "Citizen Database
(demo)". They are not in the alert feed, the cases, the notifications or the posture score.

## Measured on 30 December 2026 (Wednesday, 18:08 in Pakistan)

| Run | Events | Alerts |
|---|---|---|
| normal | 30 | 0 |
| attack | 23 | 6 of 7 rules: bulk_read, table_export, denied_access, failed_logins, permission_change, log_settings |

`odd_hours` did not fire because it was inside working hours (08:00 to 20:00, Monday to Friday). It is covered by a unit test only.
These runs show that the rules work on activity made for them. They do not measure a detection or false alarm rate.

Limits: `count(*)` returns one row, so it does not count as a bulk read. Someone with superuser rights can switch logging off; the
command itself is reported, not what follows.
