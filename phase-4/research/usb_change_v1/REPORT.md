# Insider USB rules on a fresh test set, and rules 2.5 (2026-12-26)

**Short result.** The live rules 2.4 were tested for the first time on users nobody had looked at (CERT r5.2, 2000 users, 99 insiders).
They caught **35 of 99**. The `29 of 35` measured on CERT r4.2 did not carry over: scenario 2 fell to **4 of 30**. Two new rules for scenario 3
passed the conditions fixed beforehand (0 of 10 -> **9 of 10**) and are live as 2.5. The new rule for scenario 2 did not pass and is not live.

The frozen Phase 4 model is only read (SHA-256 `82c453fb…b2bd3a91` unchanged; `--mode batch --dry-run` still 30 / 14).
All limits were chosen on CERT r4.2 and written to `protocol.json` (hash in `protocol.sha256`), and committed, before a table of r5.2 existed.
r5.2 was scored once; `study.py fresh` refuses a second run. Nothing was tuned afterwards.

## Why 2.4 missed them (CERT r4.2, `explain.json`)
- **Scenario 2, "41 days late":** in the first 28 to 39 days (median 30.5) of each malicious window there is no malicious USB use at all, only web
  visits and e-mail, which this PC does not log. A USB rule cannot be earlier than that. The avoidable delay was about 10 days.
- **Scenario 3, 0 of 10:** these insiders are administrators who sign in on hundreds of PCs (median 412) at normal hours. What is rare is a USB
  drive in a PC that belongs to someone else: only 5 of 930 normal users ever did it.

## Rules (definitions in `rules.py`)
| Rule | Fires when | Limits |
|---|---|---|
| Visitor | first USB use of an account on a PC that mainly belongs to another account | at most 2 earlier logon days there; the main account at least 20; no earlier visit of this kind on another PC |
| Handoff | after such a visit the visitor signs out and another account signs in on that PC at an hour it almost never works | within 3 days, 30 minutes, hour inside its span on under 10% of its last 60 days |
| Change (not live) | CUSUM of plug-ins per active day against the user's own 56 days before | k 1.5, h 2 |

An "exe copied just before" test was tried and dropped: it did not separate insiders from people who often carry a USB drive between PCs.

## Result on CERT r5.2 (scored once; 1901 normal users, 665,360 normal user-days)
| Rules | Scenario 1 | Scenario 2 | Scenario 3 | Scenario 4 (new) | False alarms per normal user-day | Alerts per 1000 users per weekday |
|---|---|---|---|---|---|---|
| 2.4, unchanged | 29/29 | 4/30 | 0/10 | 2/30 | 0.283% [0.239, 0.326] | 2.68 |
| Visitor or handoff alone | 0/29 | 0/30 | 9/10 | 0/30 | 0.0035% [0.0018, 0.0055] | 0.03 |
| Change alone | 12/29 | 11/30 | 0/10 | 0/30 | 0.005% [0.003, 0.007] | 0.05 |
| 2.4 + all three | 29/29 | 11/30 | 9/10 | 2/30 | 0.289% [0.246, 0.333] | 2.74 |
| **Live 2.5: 2.4 + visitor + handoff** | **29/29** | **4/30** | **9/10** | **2/30** | **0.286%** [0.243, 0.330] | **2.72** |

**Live 2.5 in total: 44 of 99 insiders (44%, 95% interval 35 to 54%); 2.4: 35 of 99 (35%, 27 to 45%).**
95% intervals of 2.5: scenario 1 88 to 100%, scenario 2 5 to 30%, scenario 3 60 to 98%, scenario 4 2 to 21%. Sources: `fresh_r52.json`, `live_25.json`.

- **Time to the first alert, caught insiders only (medians).** Scenario 1: first malicious day, 6 days left before the last one. Scenario 3: visitor on the first
  malicious day, one day left; handoff one day later, on the last day, when the other person's account is already in use. Scenario 2 with 2.4:
  day 31, with 27.5 days left, but only 4 insiders, and at least one of those alerts came 15 days *before* any malicious USB use, so by chance.
- **Scenario 4** (searching another user's PC, sending files home by e-mail) has no malicious USB use. The 2 hits are chance, not detection.

### Go-live decision, by the conditions fixed beforehand
| Rule | Condition | Result | Live |
|---|---|---|---|
| All | 2.4 + new at most 0.5% false alarms | 0.289% | - |
| Visitor + handoff | at least 3 more in scenario 3, and at least half of them | 9 more, 9 of 10 | **yes, 2.5** |
| Change | scenario 2 median at least 5 days earlier, 95% interval above 0 | 4.0 days, interval 0 to 10 | **no** |

The change rule did raise scenario 2 from 4 to 11 of 30 with 33 false alarms in 665,360 user-days. The condition had been written about delay only,
and it failed, so the rule stays off. Judging it by its catches now would be a choice made after seeing the test.

### Why scenario 2 collapsed (looked at afterwards, `after.json`)
In r5.2 these insiders were heavy USB users before (median 22.6 connects a week, r4.2: 9.6). During the theft their busiest week was only 1.3 times their
own mean (r4.2: 2.6 times), so "twice the own mean" cannot see it. This is the weakness that the 2.4 report warned about: r4.2 made the rate rule look too good.

### Secondary: what the older USB file-count rules (2.2 hour, 2.3 day and week) add
Asked for after the protocol was frozen; information only, those live rules were not changed (`secondary.json`).

| | Insiders caught only by them | Their false alarms | Share of all false alarms that only they raise | All live USB rules together with the three new ones |
|---|---|---|---|---|
| r5.2 | 0 of 99 | 0.013% of user-days | 4.2% | 0.302% |
| r4.2 | 0 of 70 | 3.69% | 92.2% | 3.95% |

On both sets they catch nobody that the behaviour rules miss. Their cost depends on how many files people normally copy, and on r4.2 it is far above the
0.5% budget. They look for bulk copying, which these insiders do not do, so CERT cannot show whether they are useful against it.

## What this means on the live PC
- **Today neither new rule can fire.** They need a second person's account. This PC has one person account (sign-ins on 23 days, 3 plug-ins, 0 hits).
- **Visitor** is ready: it fires as soon as another Windows account signs in here (at most 2 earlier days) and plugs in a USB drive.
- **Handoff** cannot fire even then for the present owner: the owner is active at every hour of the day on at least 46% of days, and the limit is 10%.
- One PC cannot see visits to other PCs. If several PCs each judged alone, r5.2 gives 0.98% false alarms per user-day for 2.4 + visitor + handoff,
  **over the budget**, from 16 people who carry a USB drive between PCs. With more PCs the visits must first be counted centrally.
- 2.4 still credits every plug-in to the operator of this PC. 2.5 credits it to the account that is signed in (4624, 4647; 4634 is not used, because
  Windows also writes it after an unlock). A PC that is switched between users without signing out is judged by the last sign-in.
- Alerts are medium (risk 60), with fixed document ids `live-usbvisitor-…` and `live-usbhandoff-…`, and tagged T1091 and T1078 (approximate).
- Tests: 12 unit tests, one compares the live code with `rules.py` on 400 random cases. **No test with a second account or a real USB drive.**

## How far to trust the fresh test
- Other users and another period of the same **synthetic** generator. Scenario 3 follows one fixed script in both releases, and visitor and handoff
  were designed after looking at that script. 9 of 10 shows that they carry over to other simulated users, not that they would catch a real attacker.
- 10 insiders are few: the interval for scenario 3 is 60 to 98%.
- The answers of r5.2 had been on this disk since 12 December (one archive for all releases); they were not opened before the scoring.
- **Archive check passed (27 December).** Only the parts of `r5.2.tar.bz2` that hold logon, device, file and LDAP were fetched first (about 220 MB of 11.1 GB);
  every bzip2 block CRC and the tar sizes were checked. The rest was downloaded later, and the whole archive matches the published SHA-256
  `9a7fadba71482474e8a2a7dddbf3620d450796d0059526db3362d41096d0f5bf`. The results above stand.
- The 4 hits of 2.5 in scenario 2 are not better than chance: 24.8% of normal USB users have an alert inside such a window (`../web_mail_v1/REPORT.md`).

## Run again
`fetch_r52.py` (probe, need, extract, rest), `events.py`, `study.py tune | design | fresh`, `after.py`, `secondary.py`, `live_25.py`; live code `phase-4/src/usb_visitor.py`.
