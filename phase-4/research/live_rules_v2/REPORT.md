# Live insider scoring, rules layer v2 (2026-12-19)

The frozen Phase 4 bundle is only read (SHA-256 `82c453fb…2eb2bd3a91` unchanged; `--mode batch --dry-run` still 30 / 14).
Code: `phase-4/src/live_rules.py`, `windows_cmdline_signals.py`, `run_elk_pipeline.py`, `build_live_baseline.py`.
Numbers: `results.json` (`compare.py`), `otrf_results_v2.json`.

## What was wrong
Scoring every stored hour of this PC with the old rules alerted on 154 of 290 normal user-hours (53.1%):
- the frozen model compares login hours with synthetic employees, so ordinary evening work looked unusual;
- SYSTEM and service events (special logons, 4672) were credited to the operator;
- on the PowerShell channel any `-EncodedCommand` or `Invoke-Expression` text counted as an attack;
- some Windows events are indexed twice and were counted twice.

## What changed
1. Model risk is capped at 30 when the hour is usual in the user's own earlier history (at least 40 active hours).
   An unusual hour, or an account without history, keeps the full model risk.
2. 4672 and PowerShell volume are compared with the user's own 99th percentile, never below the old limits.
3. PowerShell needs an attack signature (decoded payload), the same test as for Event 4688.
4. New strong rules: credential dumping commands, script or remote-SYSTEM scheduled tasks, shell services (7045),
   new accounts (4720), cleared log (1102). A strong rule alone puts the risk at 60 or more.
5. SYSTEM and service accounts are judged by rules only. Hours with a strong rule hit never enter the baseline.

## Result on this PC (walk-forward: each day is scored with a baseline from earlier days only)
| Period | Rules | Normal user-hours | False alerts | Rate | Attack user-hours caught |
|---|---|---|---|---|---|
| 30 Nov - 19 Dec | before | 290 | 154 (35 high) | 53.1% | 6/6 |
| 30 Nov - 19 Dec | after | 247 | 33 (2 high) | 13.4% | 6/6 |
| from 9 Dec | before | 163 | 83 (17 high) | 50.9% | 5/5 |
| from 9 Dec | after | 148 | 1 (0 high) | 0.7% | 5/5 |

There are fewer user-hours "after" because service accounts no longer form sessions.

## Result on recorded attacks (OTRF Security-Datasets, 9 Windows datasets)
An attack-specific rule raised an alert in 3 of 9 datasets before and in 7 of 9 now. Still missed: LSASS dump through
Task Manager over RDP, and Covenant PowerShell remoting (it alerts, but only through the generic model score).

## Limits
- One PC and one regular user. Only 6 attack user-hours, all from our own announced tests.
- The rules were designed after looking at these same hours and at the OTRF datasets. The baseline is walk-forward, the
  rule design is not, so neither table is an independent test. A fresh live session is the fair check.
- Most remaining false alerts are in the first week, before the baseline has 40 active hours, and at night hours that were
  new for the user. That learning period applies to every new account.
- An attacker who works in the user's usual hours without triggering a rule is not caught by the model part.
- Four model inputs (database and file activity) are still imputed on standard Windows hosts.

## Update 2026-12-21: rules 2.1, repeated PowerShell commands
In the night of 20-21 December the volume rule raised 6 medium alerts. They were our own scripts: a download watcher ran
the same two or three commands every minute, and one unchanged command writes about 8 events per start.

An identical PowerShell command now counts at most 24 events per window (`ps_volume`), and the user's limit is the 99th
percentile of the same measure (165 on this PC, instead of 538 raw events on 19 December or 1,368 after a rebuild).
Different commands still add up, and every event is still checked for attack signatures.

Walk-forward on this PC up to 2026-12-21 04 UTC (`compare_ps_volume.py`, `results_ps_volume.json`):

| Period | Rules | Normal user-hours | False alerts | Attack user-hours caught |
|---|---|---|---|---|
| from 30 Nov | 2 | 288 | 41 (2 high) | 6/6 |
| from 30 Nov | 2.1 | 288 | 30 (2 high) | 6/6 |
| from 9 Dec | 2 | 189 | 9 | 5/5 |
| from 9 Dec | 2.1 | 189 | 3 | 5/5 |

The change was designed after looking at these alerts, so this is not an independent test. An attacker who repeats one
unchanged command without an attack signature is no longer flagged by volume. Stored alerts are not rewritten: an analyst
must close them with a reason.
