# CERT r4.2 v4: insider model without the generator artefact (research)

Date: 2026-12-19. `protocol.json` was frozen (SHA-256 in `protocol.sha256`) before any v4 score on the 2011 test period existed.
This is the **fourth** look at that period (after v1, v2, v3), so it is not a fresh holdout. Features were picked from an audit on the
2010 days only. `phase-4/models/` was not touched (hash checked by the script) and v4 is not deployed.

## Why v3 scored AUC 1.000
CERT gives every user an exactly constant number of web visits per day: 99.8% of normal weekdays equal the user's own usual number,
against 24.5% of malicious days, because malicious events are added on top. v3 could simply see that the total had moved.

| Grouped cross-validation on 2010 (`leak_audit.py`, 58 insiders + 300 normal users) | ROC AUC | PR AUC |
|---|---|---|
| Total web visits only | 0.997 | 0.894 |
| Total web visits only, after 10% random day-to-day variation | 0.851 | 0.312 |
| Total web visits only, after 30% variation | 0.717 | 0.188 |
| v4 features | 0.974 | 0.596 |
| v4 features, after the same 30% variation in web totals | 0.973 | 0.586 |

v4 uses no total counts, volumes, durations, clock hours or account age. It uses yes/no events (night logon, USB, file copy, other PC),
the share of job-site and cloud/leak-site visits, and USB and file-copy counts, each against the same user's own earlier days.

## Test: held-out users and later months
Every 2011 row is scored by a model trained only on **other users' 2010 days**. Alert thresholds come from 2010 only.
83,982 user-days, 246 malicious (0.29%). 95% intervals are per-user bootstraps.

| Model | ROC AUC | PR AUC | Recall | Precision | Real FPR | Insiders caught (sc. 1 / 2 / 3) |
|---|---|---|---|---|---|---|
| Frozen Phase 4 model (v1 test) | 0.400 | 0.002 | 3.3% | 0.2% | 5.04% | 3/7, 0/10, 1/1 |
| v1 IsolationForest (before) | 0.819 [0.794, 0.844] | 0.0075 | 1.2% | 0.4% | 0.93% | 2/7, 0/10, 1/1 |
| v4 IsolationForest, same model type | 0.852 [0.818, 0.885] | 0.0089 | 2.4% | 0.9% | 0.79% | 3/7, 0/10, 1/1 |
| **v4 supervised, 1% threshold (primary)** | **0.994** [0.987, 0.999] | **0.670** [0.460, 0.839] | 82.1% [67.0, 94.8] | 29.5% [16.4, 43.6] | 0.58% | 7/7, 10/10, 1/1 |
| v4 supervised, 0.1% threshold | same | same | 54.1% [34.9, 75.3] | 77.8% [52.9, 94.0] | 0.045% | 6/7, 9/10, 1/1 |

- AUC difference against v1 on the same rows (paired): supervised +0.152 to +0.198, IsolationForest +0.010 to +0.054.
- Per user-week (highest day of the week), supervised: PR AUC 0.798 [0.657, 0.913]. At the 1% threshold: recall 85.2%, precision 45.7%, FPR 0.47%.
- Other user splits (seeds 1, 2): ROC AUC 0.992 and 0.989, PR AUC 0.655 and 0.655, recall 78.0% and 79.7%, all 18 insiders caught.
- The same models on the held-out users' 2010 days: ROC AUC 0.971, PR AUC 0.540.

## Limits that must be quoted with the result
1. **It only finds kinds of insider it was trained on.** Trained without any user of a scenario and tested on that scenario (2011, 1% threshold):

   | Scenario left out of training | ROC AUC | PR AUC | Insiders caught in 2011 | In 2010 |
   |---|---|---|---|---|
   | 1 (night USB, leak site, then leaves) | 0.895 | 0.002 | 2/7 | 5/23 |
   | 2 (job sites, then data theft by USB) | 0.443 | 0.002 | **0/10** | 1/24 |
   | 3 (administrator on another PC) | 0.645 | <0.001 | 0/1 | 4/9 |

   This table was corrected after the main run: two people whose accounts scenario 3 insiders used (FAW0032, FBA0348) carry malicious
   days but are not on CERT's insider list, and the first run had left them in training. They now count as scenario 3. All other numbers are from the first run.

   All insiders of one CERT scenario follow the same script, so a known script on new people is an easier task than a new attack.
2. **Most of the gain over 0.819 comes from training with labels.** v1 had none. With the same model type the gain is small and
   the 1% threshold still catches almost nothing (2.4% recall).
3. Part of the score is "which person", not "which day": inside each insider's own days the supervised AUC averages 0.893 (v1: 0.873).
   Among users who already used USB in 2010 it is 0.988, so it is not only a USB-user detector.
4. The test has 18 insiders (scenario 3 has one) plus one other person whose account a scenario 3 insider used.
   The wide intervals show this.
5. CERT r4.2 is synthetic and has far more insiders than real life. Other generator effects may remain. No real-world claim, and the live
   Windows path does not collect web categories or removable-media copies, so v4 cannot be used live as it is.

## Rerun
`python leak_audit.py`, then `python evaluate_v4.py` (about 30 minutes on the project laptop), with `phase-4/.venv-phase4`.
