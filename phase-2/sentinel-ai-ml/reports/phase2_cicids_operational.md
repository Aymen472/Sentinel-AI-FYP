# CICIDS2017 operational evaluation

Retrospective development evidence, not an independent new dataset. All fold selections were frozen before test scoring. CSE adaptation was not extended.

| Evaluation | Model | Accuracy | Attack recall | FPR | FP flows | Validation gate |
|---|---|---:|---:|---:|---:|---|
| known_all_days | xgb_family_weight | 98.320% | 91.395% | 0.003% | 14 | True |
| leave_out_2017-07-03 | xgb_family_weight | 99.996% | N/A | 0.004% | 19 | True |
| leave_out_2017-07-04 | xgb_family_weight | 96.893% | 0.007% | 0.003% | 13 | True |
| leave_out_2017-07-05 | xgb_family_weight | 63.738% | 0.399% | 0.000% | 1 | True |
| leave_out_2017-07-06 | rf_binary_weight | 99.303% | 0.000% | 0.215% | 981 | True |
| leave_out_2017-07-07 | xgb_family_weight | 59.783% | 2.143% | 0.005% | 19 | True |

## Per-family detection recall

These are binary attack-detection recalls, not multiclass attribution accuracy. Zero support is N/A. Seen refers to this fold training sample.

### known_all_days

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 25454 | True | 98.613% |
| PortScan | 31758 | True | 94.738% |
| Bot | 406 | True | 76.355% |
| Infiltration | 7 | True | 71.429% |
| Web Attack - Brute Force | 310 | True | 97.097% |
| Web Attack - XSS | 152 | True | 94.079% |
| Web Attack - Sql Injection | 8 | True | 75.000% |
| FTP-Patator | 1591 | True | 99.497% |
| SSH-Patator | 1172 | True | 98.208% |
| DoS slowloris | 1174 | True | 98.978% |
| DoS Slowhttptest | 1092 | True | 98.810% |
| DoS Hulk | 45888 | True | 84.100% |
| DoS GoldenEye | 2093 | True | 96.703% |
| Heartbleed | 0 | True | N/A |

Daily false-positive accounting:

- 2017-07-03: 3 observed FP / 105977 normal test flows; full-day normal-volume projection 14.988563556243335; held-out group subset; full-day number is a projection.
- 2017-07-04: 1 observed FP / 87188 normal test flows; full-day normal-volume projection 4.952665504427215; held-out group subset; full-day number is a projection.
- 2017-07-05: 3 observed FP / 88803 normal test flows; full-day normal-volume projection 14.853653592784026; held-out group subset; full-day number is a projection.
- 2017-07-06: 1 observed FP / 92668 normal test flows; full-day normal-volume projection 4.925216903353909; held-out group subset; full-day number is a projection.
- 2017-07-07: 6 observed FP / 84070 normal test flows; full-day normal-volume projection 29.54202450339003; held-out group subset; full-day number is a projection.

### leave_out_2017-07-03

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 0 | True | N/A |
| PortScan | 0 | True | N/A |
| Bot | 0 | True | N/A |
| Infiltration | 0 | True | N/A |
| Web Attack - Brute Force | 0 | True | N/A |
| Web Attack - XSS | 0 | True | N/A |
| Web Attack - Sql Injection | 0 | True | N/A |
| FTP-Patator | 0 | True | N/A |
| SSH-Patator | 0 | True | N/A |
| DoS slowloris | 0 | True | N/A |
| DoS Slowhttptest | 0 | True | N/A |
| DoS Hulk | 0 | True | N/A |
| DoS GoldenEye | 0 | True | N/A |
| Heartbleed | 0 | True | N/A |

Daily false-positive accounting:

- 2017-07-03: 19 observed FP / 529481 normal test flows; full-day normal-volume projection 19.0; full held-out capture day.

### leave_out_2017-07-04

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 0 | True | N/A |
| PortScan | 0 | True | N/A |
| Bot | 0 | True | N/A |
| Infiltration | 0 | True | N/A |
| Web Attack - Brute Force | 0 | True | N/A |
| Web Attack - XSS | 0 | True | N/A |
| Web Attack - Sql Injection | 0 | True | N/A |
| FTP-Patator | 7935 | False | 0.013% |
| SSH-Patator | 5897 | False | 0.000% |
| DoS slowloris | 0 | True | N/A |
| DoS Slowhttptest | 0 | True | N/A |
| DoS Hulk | 0 | True | N/A |
| DoS GoldenEye | 0 | True | N/A |
| Heartbleed | 0 | False | N/A |

Daily false-positive accounting:

- 2017-07-04: 13 observed FP / 431813 normal test flows; full-day normal-volume projection 13.0; full held-out capture day.

### leave_out_2017-07-05

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 0 | True | N/A |
| PortScan | 0 | True | N/A |
| Bot | 0 | True | N/A |
| Infiltration | 0 | True | N/A |
| Web Attack - Brute Force | 0 | True | N/A |
| Web Attack - XSS | 0 | True | N/A |
| Web Attack - Sql Injection | 0 | True | N/A |
| FTP-Patator | 0 | True | N/A |
| SSH-Patator | 0 | True | N/A |
| DoS slowloris | 5796 | False | 7.695% |
| DoS Slowhttptest | 5499 | False | 0.073% |
| DoS Hulk | 230124 | False | 0.009% |
| DoS GoldenEye | 10293 | False | 5.188% |
| Heartbleed | 11 | False | 0.000% |

Daily false-positive accounting:

- 2017-07-05: 1 observed FP / 439683 normal test flows; full-day normal-volume projection 1.0; full held-out capture day.

### leave_out_2017-07-06

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 0 | True | N/A |
| PortScan | 0 | True | N/A |
| Bot | 0 | True | N/A |
| Infiltration | 36 | False | 0.000% |
| Web Attack - Brute Force | 1507 | False | 0.000% |
| Web Attack - XSS | 652 | False | 0.000% |
| Web Attack - Sql Injection | 21 | False | 0.000% |
| FTP-Patator | 0 | True | N/A |
| SSH-Patator | 0 | True | N/A |
| DoS slowloris | 0 | True | N/A |
| DoS Slowhttptest | 0 | True | N/A |
| DoS Hulk | 0 | True | N/A |
| DoS GoldenEye | 0 | True | N/A |
| Heartbleed | 0 | True | N/A |

Daily false-positive accounting:

- 2017-07-06: 981 observed FP / 456410 normal test flows; full-day normal-volume projection 981.0; full held-out capture day.

### leave_out_2017-07-07

| Family | Test support | Seen in training | Recall |
|---|---:|---|---:|
| DDoS | 128025 | False | 4.788% |
| PortScan | 158804 | False | 0.038% |
| Bot | 1956 | False | 0.000% |
| Infiltration | 0 | True | N/A |
| Web Attack - Brute Force | 0 | True | N/A |
| Web Attack - XSS | 0 | True | N/A |
| Web Attack - Sql Injection | 0 | True | N/A |
| FTP-Patator | 0 | True | N/A |
| SSH-Patator | 0 | True | N/A |
| DoS slowloris | 0 | True | N/A |
| DoS Slowhttptest | 0 | True | N/A |
| DoS Hulk | 0 | True | N/A |
| DoS GoldenEye | 0 | True | N/A |
| Heartbleed | 0 | False | N/A |

Daily false-positive accounting:

- 2017-07-07: 19 observed FP / 413933 normal test flows; full-day normal-volume projection 19.0; full held-out capture day.

## Limits and next gate

An infeasible validation gate produces a clearly marked exploratory budget-constrained candidate, not deployment approval. The validation 50/day budget is a point estimate at a fixed 500,000 benign flows/day reference load, not a 24-hour guarantee or upper confidence bound. Monday has no attack labels, so attack recall is N/A. Heartbleed has one independent group; no reliable known-family holdout estimate is possible. Rare-family support remains too small for strong claims. Prior source exposure remains disclosed even with fresh frozen folds.

All original duplicate flow multiplicities are restored for evaluation counts. Training uses capped unique vectors and class/family weights. No SMOTE was applied; no synthetic test observations were created. No cross-dataset transfer claim is made: CICIDS/UNSW require an independently verified feature/label contract first.

XGBoost TreeSHAP explains that candidate on a predetermined validation sample; it does not explain a selected Random Forest. Contributions sum to raw log-odds, not probabilities. Do not select features or tune thresholds on these test results. Production artifacts remain unchanged.

## Pre-test protocol correction

v1 fitted models and splits were reused unchanged. Before any test prediction, v2 replaced full-source benign volumes in threshold selection with a fixed 500,000 normal flows/day reference load. Only validation scores selected the final model/threshold. Actual test-day false-positive counts and explicitly marked subset projections are reported separately. v1 has no test results. Final artifacts are in `runs/cicids_operational_v2/`.

## Interpretation and verification

Including Friday families in training fixes the earlier missing-coverage condition, but does not eliminate errors: known-family DDoS recall is 98.61%, PortScan 94.74%, and Bot 76.35%. The same known-family candidate misses 15.90% of DoS Hulk test flows. Rare-family estimates with supports 7 or 8 are not reliable population guarantees.

The unseen-Friday fold yields only 2.14% overall recall: DDoS 4.79%, PortScan 0.038%, Bot 0%. Thursday yields zero attack recall and 981 false-positive flows, exceeding the operational budget. Tuesday's 96.89% accuracy coexists with just 0.007% attack recall. This is why accuracy and few false alarms cannot stand alone as success criteria.

Verification reproduced metrics from saved scores, reproduced thresholds from validation scores at the fixed reference load, checked saved model/split hashes and disjoint groups, and accounted for all 2,827,876 original source rows across the five day tests. Three focused protocol tests passed. No thresholds were changed after test scoring.

Figures: `cicids_operational_figures/known_family_recall.png`, `cicids_operational_figures/friday_unseen_family_recall.png`, `cicids_operational_figures/xgb_validation_shap.png`.

Reproduction order: `evaluate_cicids_operational.py prepare`, `evaluate_cicids_operational.py train`, `finalize_cicids_operational.py`, `verify_cicids_operational.py`, `render_cicids_operational.py`. Existing run directories are intentionally protected from overwrite. Archive a separate copy of the project or choose new run paths for a new experiment; do not delete original evidence. The original v1 `evaluate` stage is not the accepted final evaluation.
