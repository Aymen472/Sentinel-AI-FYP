# Insider web and mail signs on CERT r5.2 (2026-12-27)

**Short result.** Two simple rules were written and limited on CERT r4.2, frozen, and scored once on CERT r5.2. With them, the live USB rules 2.5 would go
from **44 to 92 of 99** insiders at 0.320% false alarms per normal user-day. Both rules passed the conditions fixed beforehand.
**They are not live and cannot run on this PC today:** it logs neither web names nor mail. All of it is **synthetic data**, and 92 of 99 says how well the
rules fit the scripts of this simulator, not how many real insiders they would catch.

The frozen Phase 4 model and the live rules were not touched. No detection rule went live.

## The two rules (definitions in `rules.py`, sites in `domains.py`)
| Rule | Aimed at | Fires when |
|---|---|---|
| `job_usb` | scenario 2: looks for a new job, later takes data on USB | within 7 days at least 2 job sites that are new for this user (56 days), and within 60 days after that at least 5 USB plug-ins in a week, no fewer than the user's own weekly mean. Neither sign alone gives an alert |
| `away_mail` | scenario 4: signs in on another person's PC, sends files home | mail with attachments to an outside address from a PC that mainly belongs to another account, on 2 days within 30, at most 1 such day in the 90 days before |

## Order of work
1. Limits chosen on r4.2 only (`tuning.json`, `design_r42.json`). r4.2 has no scenario 4, so `away_mail` was limited without any example to catch.
2. `protocol.json` (SHA-256 `5a335172…56c4d0da`) with the hashes of the code was committed before r5.2 web or mail data were read.
3. The whole r5.2 archive was downloaded and matches the published SHA-256 (`9a7fadba…96d0f5bf`).
4. `study.py score` ran once (`score_r52.json`); it refuses a second run. Nothing was tuned afterwards.

**This test is only partly fresh.** Web and mail data of r5.2 were new. Its insiders, their windows, logons and USB use had been scored in `../usb_change_v1`,
and it was known before RATIO was chosen that a high ratio does badly there. `protocol.json` lists everything that had been seen.

## Result on r5.2 (1901 normal users, 665,360 normal user-days, 99 insiders)
| Rules | Scenario 1 | Scenario 2 | Scenario 3 | Scenario 4 | All | False alarms per normal user-day | Alerts per 1000 users per weekday |
|---|---|---|---|---|---|---|---|
| Live 2.5 | 29/29 | 4/30 | 9/10 | 2/30 | 44/99 | 0.286% [0.243, 0.330] | 2.72 |
| `job_usb` alone | 0/29 | 23/30 | 0/10 | 0/30 | 23/99 | 0.038% [0.032, 0.045] | 0.36 |
| `away_mail` alone | 0/29 | 0/30 | 0/10 | 30/30 | 30/99 | 0 as recorded, see below | 0 |
| 2.5 + `job_usb` | 29/29 | 24/30 | 9/10 | 2/30 | 64/99 | 0.320% [0.275, 0.365] | 3.04 |
| **2.5 + both** | **29/29** | **24/30** | **9/10** | **30/30** | **92/99** | **0.320%** [0.275, 0.365] | **3.04** |

95% intervals of the recall, 2.5 + both: scenario 1 88 to 100%, scenario 2 63 to 90%, scenario 3 60 to 98%, scenario 4 89 to 100%, all 86 to 97%.
`job_usb` alone in scenario 2: 59 to 88%.

**Time (caught insiders only, medians, range in brackets).** `job_usb`: 3 days after the first malicious day (0 to 44), 49 days left before the last one (14 to 58).
`away_mail`: 7 days after it (1 to 34), 63 days left (31 to 81).

**Chance level.** Share of normal USB users who have an alert inside a scenario 2 window: `job_usb` 7.6%, against 77% caught. Live 2.5: 24.8%, against 13%
(4 of 30) caught, so **its hits in scenario 2 are not better than chance**.

### Conditions fixed beforehand
| Condition | Result | |
|---|---|---|
| 2.5 + both at most 0.5% false alarms | 0.320% | passed |
| `job_usb`: at least 8 more in scenario 2, and lower 95% bound above twice the chance level | 20 more; 59% against 15.3% | passed |
| `away_mail`: at least half of scenario 4 | 30 of 30 | passed |

They decide only whether it is worth asking the owner about more logging, not whether a rule goes live.

## Why these numbers look better than reality
- **Zero false alarms of `away_mail` are built in.** In CERT no normal user ever mails attachments outside from another person's PC. Real people do. With 30 of 30 and
  0 false alarms the rule has found the script of the simulator. The false-alarm rate with real people is **unknown**.
- A stress test assumes that normal users on other people's PCs mail attachments at their own usual rate: `away_mail` 0.088%, 2.5 + both **0.408%** [0.361, 0.455].
  This is still inside the budget, but it is an assumption, not a measurement.
- **`job_usb` marks a risk, not a theft.** 19 of the 21 caught insiders with a recorded malicious USB use were flagged before it. (2 more caught insiders have none
  in the answer file.) Looking for a job is legal and private.
- **Most people it flags are innocent.** `job_usb` flagged 163 normal users and 23 insiders, so about 1 in 8 flagged people was an insider, in a data set where
  1 in 20 users is one. Real companies have far fewer insiders.
- Both releases come from the same generator and very probably use the same job sites. A real person may use a site that is not on the list.
- Scenario 3 has 10 insiders, so its interval is wide.

## Variants, reported but not used for any decision
| Variant | Caught | False alarms |
|---|---|---|
| `job_usb`, at least 1.25 x the own mean | 16/30 | 0.024% |
| `job_usb`, no comparison with the own mean | 23/30 | 0.044% |
| `away_mail`, 1 day | 30/30 | 0 as recorded |
| `away_mail`, 3 days | 27/30 | 0 as recorded |

The comparison with the own mean (ratio 1.0) saved 39 false alarms with the same number caught, two days later in the median; most of the work is done by the new job sites.

## Would another release give a fresh test?
No. Every other CERT release has at most one insider per scenario (r5.1 four in total, r6.1 and r6.2 five). They could show whether a rule fires on one
new case and how often it is wrong for other normal users, but not a recall. A real check needs data that this simulator did not make.

## On this PC
See `LIVE_DESIGN.md`. `job_usb` would need the Windows DNS client log, which is off; switching it on is the owner's privacy decision. `away_mail` cannot run
here: there is no mail log and only one person account.

## Run again
`tables.py r5.2 all` (checks the archive SHA-256 first), `study.py tune | design | score`; tests `phase-4/tests/test_web_mail_study.py`, `test_web_signals.py`.

## Table for the thesis

**Table X. Evaluation of behavioural insider-threat rules on the CERT r5.2 synthetic data set.**

| Item | Description |
|---|---|
| Method | Explainable, rule-based detection that compares each user with that user's own past. Live rule set 2.5 (USB behaviour) was extended offline by two rules: R1, visits to previously unvisited job-search sites followed by sustained USB use; R2, repeated external e-mail with attachments sent from a computer mainly used by another account. |
| Data | Design: CERT r4.2 (1,000 users, 70 insiders). Evaluation: CERT r5.2 (2,000 users, 99 insiders; 665,360 normal user-days). Archive integrity was verified against the published SHA-256 checksum. |
| Frozen limits, R1 | At least 2 new job sites in 7 days (56-day personal history); within 60 days, at least 5 USB connections in 7 days and at least 1.0 times the user's own weekly mean. |
| Frozen limits, R2 | At least 2 days in 30, with at most 1 such day in the preceding 90 days; the other account has at least 20 logon days on that computer, and more than the sender. |
| Procedure | Limits and code hashes were committed before the r5.2 web and e-mail data were read; r5.2 was then scored once. |

| Insider scenario | Rules 2.5: detected (95% CI) | Rules 2.5 + R1 + R2: detected (95% CI) |
|---|---|---|
| 1. After-hours logon, USB copying, upload to a leak site | 29/29 (88–100%) | 29/29 (88–100%) |
| 2. Job search followed by data theft via USB | 4/30 (5–30%) | 24/30 (63–90%) |
| 3. Administrator misusing another person's computer and account | 9/10 (60–98%) | 9/10 (60–98%) |
| 4. Files of another user's computer sent to a private e-mail address | 2/30 (2–21%) | 30/30 (89–100%) |
| **All scenarios** | **44/99 (35–54%)** | **92/99 (86–97%)** |
| False alarms per normal user-day | 0.286% (0.243–0.330%) | 0.320% (0.275–0.365%) |
| False alarms, stress assumption for R2 | not applicable | 0.408% (0.361–0.455%) |

*Notes.* Recall intervals are Wilson score intervals; false-alarm intervals are bootstrap intervals over users. An insider counts as detected if at least one alert
falls between the first and the last malicious day.

*Limitations.* (1) CERT is synthetic and both releases stem from the same generator; the results show transfer between simulated populations, not performance against
real insiders. (2) The evaluation is only partly fresh, because the r5.2 logon and USB data had been scored in an earlier experiment. (3) No normal CERT user sends
external attachments from another person's computer; the false-alarm rate of R2 is therefore zero by construction and unknown in practice. (4) R1 indicates elevated
risk, usually before any data theft, and is not evidence of wrongdoing. (5) In scenario 2, rules 2.5 alone perform no better than chance (chance level 24.8%). (6) R1
and R2 are offline research results and are not deployed: the monitored host records neither web destinations nor e-mail.
