# Phase 2 v11 - multi-split repeat of the v10 unseen-family study

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-11T12:00:00.722198+00:00. Fold code: generalisation_v10.run_fold, unchanged. 5 row splits (salts: split_0 = `cicids-v9`, split_1 = `cicids-v11-s1`, split_2 = `cicids-v11-s2`, split_3 = `cicids-v11-s3`, split_4 = `cicids-v11-s4`). split_0 is the published v10 split, re-run. Thresholds on benign validation rows only. Cells are mean +/- sample std (min-max) of recall in %, over splits.

## Verdict (written after reading the numbers)

Repeating the v10 fusion study on five row splits confirms the pooled result. split_0 is the published v10 split; it was re-run and reproduced exactly (largest recall difference 0.00 points). Over the five splits, the mean-fused Hybrid detects 98.4 ± 0.4% of unseen-family attack rows at 0.99% benign FPR (97.9 ± 0.5% with the attack spread over 10 sources, 98.0 ± 0.4% with a new source per attack flow). At 5% FPR the pooled figure is 99.6 ± 0.2%.

The per-family picture is less stable. DoS, DDoS and WebAttack are 100% on every split, PortScan is 96.6 ± 0.2%, and Infiltration is 92.2 ± 1.2% (36 rows only). Patator (88.9 ± 9.1%, range 79.3-98.5%) and Botnet (87.2 ± 12.7%, range 72.3-96.9%) depend strongly on the split, so the worst split must be quoted with the mean. The published v10 Patator figure (79.3%) was the worst of the five splits, and the published Botnet figure (96.9%) was the best.

The fusion is justified by the failures it avoids: model A alone falls to 2.3% on unseen PortScan in one split when every attack flow has a new source IP, and model B alone falls to 39.0% on unseen Botnet in one split; the mean fusion avoids both.

Scope is unchanged: every split is drawn from CICIDS2017 (unseen attack family, same network and capture). The cross-day and cross-dataset limits (Friday, CICDDoS2019 Portmap, UNSW-NB15) are not addressed by this study. Research only: the frozen v4 model remains the live detector, and the 42 frozen files were re-hashed unchanged after the run.


Reproducibility check: split_0 re-run vs published v10 (fused mean, 1% FPR), largest absolute recall difference over 7 families = 0.00 points.

## 1% FPR, original source IPs

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 96.8 +/- 0.6 (96.4-97.9) | 95.8 +/- 0.6 (94.9-96.6) | 96.5 +/- 0.2 (96.3-96.9) | 96.6 +/- 0.2 (96.2-96.9) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (99.9-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 78.0 +/- 9.1 (63.0-87.5) | 86.8 +/- 11.0 (74.2-98.0) | 82.6 +/- 14.5 (70.7-98.5) | 88.9 +/- 9.1 (79.3-98.5) |
| Botnet | 90.8 +/- 9.0 (78.5-97.4) | 60.1 +/- 20.4 (39.0-83.8) | 85.8 +/- 14.9 (67.9-97.3) | 87.2 +/- 12.7 (72.3-96.9) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 92.8 +/- 1.5 (91.7-94.4) | 92.8 +/- 1.5 (91.7-94.4) | 92.8 +/- 1.5 (91.7-94.4) | 92.2 +/- 1.2 (91.7-94.4) |
| **pooled recall** | 98.1 +/- 0.2 | 98.0 +/- 0.5 | 98.2 +/- 0.5 | 98.4 +/- 0.4 |
| benign FPR | 0.98 +/- 0.02 | 0.98 +/- 0.02 | 0.99 +/- 0.01 | 0.99 +/- 0.01 |

## 1% FPR, attack spread over 10 sources

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 64.3 +/- 35.4 (24.9-93.6) | 95.8 +/- 0.7 (94.7-96.6) | 95.3 +/- 0.5 (94.5-95.7) | 95.1 +/- 0.4 (94.5-95.6) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (99.9-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 65.3 +/- 13.9 (53.7-86.3) | 88.3 +/- 12.3 (68.1-98.0) | 77.4 +/- 18.7 (57.3-97.5) | 85.6 +/- 12.1 (68.7-97.5) |
| Botnet | 98.6 +/- 1.1 (97.0-100.0) | 65.6 +/- 16.2 (43.3-80.0) | 97.7 +/- 2.3 (94.0-99.9) | 98.4 +/- 1.4 (96.1-99.6) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 94.4 +/- 2.0 (91.7-97.2) | 92.8 +/- 1.5 (91.7-94.4) | 93.3 +/- 2.5 (91.7-97.2) | 93.3 +/- 1.5 (91.7-94.4) |
| **pooled recall** | 87.3 +/- 11.1 | 98.1 +/- 0.5 | 97.7 +/- 0.6 | 97.9 +/- 0.5 |
| benign FPR | 0.98 +/- 0.02 | 1.00 +/- 0.01 | 0.99 +/- 0.01 | 0.99 +/- 0.01 |

## 1% FPR, new source per attack flow

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 69.7 +/- 38.1 (2.3-94.7) | 96.0 +/- 1.0 (94.6-97.2) | 95.4 +/- 0.5 (94.5-95.8) | 95.3 +/- 0.5 (94.7-95.9) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 65.5 +/- 17.4 (49.8-93.9) | 88.3 +/- 12.3 (68.1-98.0) | 78.3 +/- 17.4 (62.2-97.5) | 87.0 +/- 9.8 (76.5-97.5) |
| Botnet | 99.0 +/- 0.8 (98.0-100.0) | 92.0 +/- 8.6 (81.0-98.4) | 99.2 +/- 0.9 (98.2-100.0) | 99.5 +/- 0.6 (98.6-100.0) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 94.4 +/- 2.0 (91.7-97.2) | 99.4 +/- 1.2 (97.2-100.0) | 98.9 +/- 1.5 (97.2-100.0) | 98.3 +/- 1.5 (97.2-100.0) |
| **pooled recall** | 89.0 +/- 12.3 | 98.3 +/- 0.5 | 97.7 +/- 0.6 | 98.0 +/- 0.4 |
| benign FPR | 0.98 +/- 0.02 | 1.00 +/- 0.01 | 0.99 +/- 0.01 | 0.99 +/- 0.01 |

## 5% FPR, original source IPs

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 98.4 +/- 0.6 (97.7-99.1) | 97.5 +/- 0.8 (96.7-98.4) | 98.8 +/- 0.4 (98.2-99.2) | 98.7 +/- 0.6 (97.8-99.2) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 99.6 +/- 0.8 (98.2-100.0) | 99.5 +/- 0.8 (98.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Botnet | 99.4 +/- 0.4 (98.9-100.0) | 93.3 +/- 6.7 (81.8-99.2) | 99.3 +/- 0.4 (98.9-100.0) | 99.4 +/- 0.3 (99.2-100.0) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 99.4 +/- 1.2 (97.2-100.0) | 98.3 +/- 2.5 (94.4-100.0) | 98.9 +/- 1.5 (97.2-100.0) | 98.9 +/- 1.5 (97.2-100.0) |
| **pooled recall** | 99.5 +/- 0.2 | 99.2 +/- 0.3 | 99.6 +/- 0.1 | 99.6 +/- 0.2 |
| benign FPR | 4.95 +/- 0.05 | 4.97 +/- 0.04 | 4.97 +/- 0.05 | 4.97 +/- 0.04 |

## 5% FPR, attack spread over 10 sources

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 96.5 +/- 0.7 (95.7-97.6) | 97.7 +/- 0.8 (96.8-98.4) | 97.9 +/- 0.8 (96.6-98.6) | 97.8 +/- 0.8 (96.6-98.6) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 99.3 +/- 1.4 (96.8-100.0) | 99.9 +/- 0.1 (99.7-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Botnet | 100.0 +/- 0.0 (100.0-100.0) | 94.8 +/- 5.0 (87.6-99.7) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 99.4 +/- 1.2 (97.2-100.0) | 98.3 +/- 2.5 (94.4-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| **pooled recall** | 98.8 +/- 0.2 | 99.2 +/- 0.3 | 99.3 +/- 0.2 | 99.3 +/- 0.3 |
| benign FPR | 4.96 +/- 0.05 | 5.00 +/- 0.04 | 5.00 +/- 0.05 | 5.01 +/- 0.05 |

## 5% FPR, new source per attack flow

| Family | A: v7 features | B: v9 d features | fused: max pct | fused: mean |
|---|---:|---:|---:|---:|
| PortScan | 97.0 +/- 0.9 (95.9-98.4) | 98.3 +/- 1.2 (97.0-99.9) | 98.2 +/- 1.2 (96.7-99.9) | 98.2 +/- 1.2 (96.5-99.9) |
| DoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| DDoS | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Patator | 99.2 +/- 1.6 (96.3-100.0) | 99.9 +/- 0.1 (99.8-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Botnet | 100.0 +/- 0.0 (100.0-100.0) | 99.7 +/- 0.4 (99.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| WebAttack | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| Infiltration | 99.4 +/- 1.2 (97.2-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) | 100.0 +/- 0.0 (100.0-100.0) |
| **pooled recall** | 99.0 +/- 0.2 | 99.5 +/- 0.4 | 99.4 +/- 0.4 | 99.4 +/- 0.4 |
| benign FPR | 4.96 +/- 0.05 | 5.01 +/- 0.04 | 5.01 +/- 0.05 | 5.01 +/- 0.05 |
