# Web signs on this PC: design, not switched on (2026-12-26)

Nothing in this file is active. `config/web_signals.json` says `"enabled": false`, no live script imports `phase-4/src/web_signals.py`, Winlogbeat was
not changed and no Windows log was switched on. Switching it on is the owner's decision, because it records something about web use.

## What this PC could log (checked read-only on 26 Dec 2026)
| Sign | Source | State here |
|---|---|---|
| Job, cloud-storage and webmail sites | `Microsoft-Windows-DNS-Client/Operational`, Event 3008 (name looked up) | the log exists, **switched off** |
| Sign-in on another person's PC | Security 4624, 4647 | collected, used by rules 2.5; one person account only, so nothing to see |
| Reads of protected files | Security 4663 on the watched folder | collected, used by rules 2.2 and 2.3 |
| E-mail with attachments | none | not available. The mail rule of the study cannot run here |

## How the names would be filtered
1. Windows writes every looked-up name to its own local log. **This part cannot be filtered:** other names stay in that file on this PC until they are
   overwritten (it holds about 1 MB), and administrators and programs with access to the log can read them.
2. Winlogbeat drops every event whose name is not on the list of 37 sites, and removes the answer and the message text. Nothing else leaves the PC.
   `python phase-4/src/web_signals.py` prints this block.
3. The scoring keeps, per account and day, only which list entries occurred: no time of day, no count, no sub-domain, no page.

## Rules it would allow
- **Job sites and USB** (`job_usb`): as in the study, one alert per 60 days, both signs needed. It needs about 5 weeks of recording first.
- **Visiting account and webmail or cloud storage** (`away`): a weaker stand-in for the mail rule. **It was not tested on any data**, and needs a
  second Windows account on this PC.

## Limits to know before deciding
- Looking for a job is legal and private. On CERT r4.2 every one of these alerts came before any theft, on r5.2 19 of 21. Such an alert may only be a reason to
  look at file and USB events, never proof. In a company this needs a clear policy, information for the staff and legal advice.
- A browser that uses its own DNS or DNS over HTTPS does not appear in this log. Whether that is so here was not checked.
- A name lookup is not a visit: pages also load names in the background (LinkedIn buttons, for example), so real false alarms can be higher than on CERT.
- The Winlogbeat block was only checked by unit tests, never with Winlogbeat itself.

## If the owner says yes
1. As administrator: `wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true` (undo: `/e:false`).
2. Add the printed block to `winlogbeat.yml`, run `winlogbeat test config`, restart the service, and check in Elasticsearch that only listed names arrive.
3. Set `"enabled": true` and connect the two functions to `slow_theft_job.py` (small change; then unit tests and the full check).
