# Kibana detection rules

`sentinel_ai_rules.ndjson` is the export of all 15 Sentinel-AI rules. It can be imported in Kibana under
Security > Rules > Import. `rule_definitions.py` holds the source of the five rules added on 2026-12-19.

| Rule | Windows event | Severity | Evidence on 2026-12-19 |
|---|---|---|---|
| r11 Known attack tool or credential dump | 4688, PowerShell 400/800 | Critical | Live alert raised by a harmless test (08:06 UTC) |
| r12 Audit log cleared | 1102 (Security), 104 (System) | High | Synthetic documents only; no real event has ever been stored |
| r13 Audit policy changed | 4719 | High | Matches the one real event (2026-12-07) |
| r14 New service installed | 7045, 4697 | Medium | Matches 19 stored real events in 30 days |
| r15 Insider off-hours activity | 4624 logon types 2, 7, 10, 11 | Medium | Matches 4 real sign-ins in 30 days |

## Commands

Run these in this folder:

```powershell
python manage_rules.py preview 30
python manage_rules.py apply
python manage_rules.py export
```

`preview` runs the rules over past data and writes no real alerts. TLS is always verified.

## Tests

- **r11:** a copy of the harmless Windows `hostname.exe`, renamed to `pwdump.exe`, was run once and then deleted. The live rule raised one Critical alert 6 minutes later.
  No real attack tool was used.
- **r12:** previewed against four synthetic documents in a throwaway index, which was then deleted. The two
  log-cleared documents matched and the two others did not. The real Windows logs were not cleared.
- **r13, r14, r15:** previewed against real stored events. No new live trigger was made, because changing the audit
  policy or installing a service needs administrator rights.

## Known limits

- r11 matches names and arguments. A renamed or custom tool can be missed, and a developer command that contains the
  same words will alert.
- r14 also alerts on normal software updates. In the 30-day preview most matches were updates of installed apps.
- r14: Event 4697 has never been seen here, so 7045 does the work.
- r15 uses a fixed 00:00 to 05:59 window in Pakistan time (UTC+5). A user who stays signed in without locking the PC is
  not seen.
- The rules look back 15 minutes. Events that arrive later than that are missed.
