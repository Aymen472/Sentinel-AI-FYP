# Phase 2 generalisation study v6 - unseen attack families, CICIDS2017 + UNSW-NB15

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-07T10:45:56.392351+00:00 (before any model in this study was trained). Primary decision: op1 fused (supervised OR anomaly), reference normalisation from benign TRAINING rows.

Hybrid weights (fixed, not tuned): CICIDS {'random_forest': 0.5, 'xgboost': 0.25, 'dnn': 0.25}, UNSW {'random_forest': 0.4, 'xgboost': 0.4, 'dnn': 0.2}. Operating points (benign VALIDATION FPR budget of the fused decision): op1 = 1% total (0.5% anomaly), op5 = 5% total (1% anomaly). Anomaly layer = IsolationForest + kNN distance trained on benign training rows only. 'Recall' on the held-out family = share of that family's rows flagged; FPR is measured on unseen benign TEST rows. P@1% = precision if attacks were 1% of traffic.

## Verdict (written after reading the numbers)

**Nothing here is deployed. Frozen v4 (CICIDS), UNSW v3 and Phase 4 are unchanged (42 files re-hashed after every step). Phase 2-7 numbers do not change.**

1. **Within one network, the Hybrid often detects attack families it never saw - but not all of them.**
   - UNSW-NB15 (part 4), supervised Hybrid alone at 1% benign-validation FPR: unseen Exploits 98.3%, DoS 99.8%, Backdoor 100%, Reconnaissance 98.4%, Shellcode 98.1%, Analysis 84.8%, Worms 95.3% (43 rows); Fuzzers 58.6%, Generic 69.7%.
   - CICIDS2017, same setting: unseen DDoS 100%, DoS 98.8%, Botnet 95.9%, Infiltration 91.7% (36 rows); Patator 57.4%; WebAttack 16.4%; **PortScan 0.34%**.
   - At a 5% budget the fused decision reaches 98-100% on every unseen family except CICIDS PortScan (4.3%), at 4.4-6.0% measured benign test FPR.
   - When the same family IS in training (reference model), recall is 95-100% at <= 1.1% FPR for every family except UNSW Fuzzers (78.0%) and Analysis (85.2%). The gap between that and the unseen numbers is the honest "zero-day" cost.
2. **The pre-registered primary (fused supervised OR anomaly at a 1% total budget) is a negative result.** Splitting the 1% budget gives the anomaly path 0.5%, which tightens the supervised threshold. The fusion therefore loses recall against the supervised model alone: CICIDS DoS 98.8% -> 76.7%, Botnet 95.9% -> 58.8%; UNSW Generic 69.7% -> 17.4%, Fuzzers 58.6% -> 43.6%. The anomaly path added few unique detections at this budget (0-206 rows per family). At the 5% budget the fusion is what reaches 98-100%.
3. **The anomaly layer ranks well but its 0.5-1% threshold is too strict.** Benign-only AUROC is 0.89-0.995 on unseen families (CICIDS PortScan 0.982), yet the anomaly path alone catches only 0-92% of a family at 1% (CICIDS PortScan 1.6%). Scan flows sit just above normal traffic.
4. **UNSW TTL artefact check.** Dropping sttl/dttl/ct_state_ttl barely changes most families. Unseen Generic falls from 69.7% to 3.1% (supervised, 1%) but is still 100% at 5%.
5. **Cross-dataset transfer does not work without the target's own benign baseline.**
   - Unseen, trained on CICIDS2017 and scored on UNSW-NB15: supervised AUROC 0.443; fused 16.3% recall at 10.7% FPR.
   - Unseen, trained on UNSW-NB15 and scored on CICIDS2017: supervised AUROC 0.128 (inverted); fused 92.7% recall only at 78.1% FPR.
   - With 1% of the target's benign rows used to re-normalise and set thresholds (no attack labels), CICIDS -> UNSW reaches **81.7% recall at 0.75% FPR**. UNSW -> CICIDS still fails (0.55% at 1.17%).
   - The 12 common features also differ in definition (payload vs header-inclusive bytes).
6. **Thesis-safe claim:** "In leave-one-attack-family-out tests on CICIDS2017 and UNSW-NB15, the Hybrid detects most attack families never seen in training (e.g. DDoS 100%, DoS 98.8%, Exploits 98.3% at 1% FPR; 98-100% for 15 of 16 families at a ~5% FPR budget). At 1% FPR the exceptions are port scans (0.3%), web attacks (16%) and brute-force (57%); at ~5% only port scans remain undetected (4.3%). Detection does not transfer to a different network without a short benign baseline of that network."
   - Do not claim general zero-day detection on unknown networks.

Caveats:
- UNSW uses only part 4 of the raw release (the official train/test CSVs are not on this machine).
- Held-out family test sets are capped at 60,000 random rows.
- Families under 100 rows (CICIDS Infiltration 36, UNSW Worms 43) are flagged small-n.
- Splits group by Flow ID (CICIDS) or by exact model-input duplicate (UNSW). Benign test rows come from the same captures as the training rows, so the unseen-family results are within-network.


## UNSW-NB15 leave-one-family-out - primary_all_features

440,044 rows (part 4). Family counts: Normal 351,150, Generic 61,878, Exploits 11,439, Fuzzers 5,390, DoS 4,907, Reconnaissance 3,530, Analysis 670, Backdoor 666, Shellcode 371, Worms 43.

Families with >= 100 rows: 8. Unseen-family recall (fused op1): median 94.20%, range 17.40%-100.00%; benign test FPR range 1.00%-1.05%.

| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | Fused op5: recall / FPR | AUROC sup / anom |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Generic | 60,000 | 99.99% | 69.68% | 0.85% | **17.40% / 1.00% / 14.9%** | 17.1-17.7% | 4 | 100.00% / 4.64% | 0.991 / 0.977 |
| Exploits | 11,439 | 98.82% | 98.26% | 37.01% | **97.35% / 1.01% / 49.3%** | 97.0-97.6% | 15 | 100.00% / 4.92% | 0.999 / 0.980 |
| Fuzzers | 5,390 | 78.04% | 58.65% | 14.90% | **43.60% / 1.04% / 29.7%** | 42.3-44.9% | 199 | 100.00% / 6.03% | 0.991 / 0.967 |
| DoS | 4,907 | 99.57% | 99.78% | 17.20% | **99.63% / 1.05% / 48.9%** | 99.4-99.8% | 11 | 100.00% / 4.96% | 1.000 / 0.971 |
| Reconnaissance | 3,530 | 100.00% | 98.41% | 18.64% | **93.80% / 1.03% / 47.9%** | 93.0-94.5% | 0 | 100.00% / 5.15% | 0.999 / 0.970 |
| Analysis | 670 | 85.25% | 84.78% | 8.96% | **84.93% / 1.03% / 45.5%** | 82.0-87.4% | 13 | 100.00% / 4.91% | 0.997 / 0.969 |
| Backdoor | 666 | 100.00% | 100.00% | 14.71% | **100.00% / 1.04% / 49.3%** | 99.4-100.0% | 0 | 100.00% / 4.35% | 1.000 / 0.969 |
| Shellcode | 371 | 96.55% | 98.11% | 14.29% | **94.61% / 1.00% / 48.8%** | 91.8-96.5% | 0 | 100.00% / 5.09% | 0.999 / 0.968 |
| Worms (small n) | 43 | 100.00% | 95.35% | 48.84% | **95.35% / 1.06% / 47.7%** | 84.5-98.7% | 0 | 100.00% / 4.92% | 0.999 / 0.986 |


Reference model (all families seen in training):

| Family (seen in training) | Fused op1 recall | Supervised op1 recall |
|---|---:|---:|
| Analysis | 85.25% | 86.07% |
| Backdoor | 100.00% | 100.00% |
| DoS | 99.57% | 100.00% |
| Exploits | 98.82% | 99.59% |
| Fuzzers | 78.04% | 88.97% |
| Generic | 99.99% | 100.00% |
| Reconnaissance | 100.00% | 100.00% |
| Shellcode | 96.55% | 98.28% |
| Worms | 100.00% | 100.00% |
| benign test FPR | 1.03% | 0.97% |

## UNSW-NB15 leave-one-family-out - ablation_no_ttl

440,044 rows (part 4). Family counts: Normal 351,150, Generic 61,878, Exploits 11,439, Fuzzers 5,390, DoS 4,907, Reconnaissance 3,530, Analysis 670, Backdoor 666, Shellcode 371, Worms 43.

Families with >= 100 rows: 8. Unseen-family recall (fused op1): median 94.76%, range 2.79%-99.25%; benign test FPR range 1.10%-1.13%.

| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | Fused op5: recall / FPR | AUROC sup / anom |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Generic | 60,000 | 99.98% | 3.09% | 0.83% | **2.79% / 1.12% / 2.5%** | 2.7-2.9% | 11 | 100.00% / 5.21% | 0.978 / 0.922 |
| Exploits | 11,439 | 97.73% | 98.13% | 34.24% | **95.58% / 1.12% / 46.3%** | 95.2-95.9% | 36 | 100.00% / 5.16% | 0.999 / 0.974 |
| Fuzzers | 5,390 | 75.84% | 58.63% | 11.80% | **40.61% / 1.13% / 26.7%** | 39.3-41.9% | 154 | 98.27% / 4.90% | 0.990 / 0.950 |
| DoS | 4,907 | 98.99% | 99.67% | 15.96% | **98.84% / 1.11% / 47.3%** | 98.5-99.1% | 3 | 100.00% / 4.87% | 1.000 / 0.963 |
| Reconnaissance | 3,530 | 99.88% | 99.58% | 18.70% | **94.90% / 1.12% / 46.2%** | 94.1-95.6% | 1 | 100.00% / 5.02% | 0.999 / 0.955 |
| Analysis | 670 | 85.34% | 84.18% | 5.52% | **82.54% / 1.12% / 42.6%** | 79.5-85.2% | 2 | 100.00% / 5.01% | 0.997 / 0.961 |
| Backdoor | 666 | 99.15% | 100.00% | 12.76% | **99.25% / 1.11% / 47.4%** | 98.3-99.7% | 0 | 100.00% / 5.05% | 1.000 / 0.961 |
| Shellcode | 371 | 98.53% | 98.38% | 15.09% | **94.61% / 1.10% / 46.4%** | 91.8-96.5% | 0 | 100.00% / 5.02% | 0.999 / 0.948 |
| Worms (small n) | 43 | 91.67% | 97.67% | 53.49% | **95.35% / 1.12% / 46.1%** | 84.5-98.7% | 0 | 100.00% / 5.03% | 0.999 / 0.982 |


Reference model (all families seen in training):

| Family (seen in training) | Fused op1 recall | Supervised op1 recall |
|---|---:|---:|
| Analysis | 85.34% | 88.79% |
| Backdoor | 99.15% | 100.00% |
| DoS | 98.99% | 99.78% |
| Exploits | 97.73% | 99.44% |
| Fuzzers | 75.84% | 90.83% |
| Generic | 99.98% | 99.99% |
| Reconnaissance | 99.88% | 100.00% |
| Shellcode | 98.53% | 100.00% |
| Worms | 91.67% | 91.67% |
| benign test FPR | 1.14% | 1.01% |

## CICIDS2017 leave-one-family-out

2,087,992 rows (5 days, corrected CICFlowMeter, 'Attempted' rows excluded). Family counts: Normal 1,582,561, PortScan 230,833, DoS 171,645, DDoS 95,144, Patator 6,933, Botnet 736, WebAttack 104, Infiltration 36.

Families with >= 100 rows: 6. Unseen-family recall (fused op1): median 58.10%, range 0.43%-100.00%; benign test FPR range 0.80%-0.87%.

| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | Fused op5: recall / FPR | AUROC sup / anom |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 100.00% | 0.34% | 1.55% | **0.43% / 0.85% / 0.5%** | 0.4-0.5% | 128 | 4.28% / 4.83% | 0.779 / 0.982 |
| DoS | 60,000 | 100.00% | 98.84% | 9.05% | **76.72% / 0.80% / 49.2%** | 76.4-77.1% | 206 | 99.97% / 4.67% | 0.996 / 0.915 |
| DDoS | 60,000 | 100.00% | 100.00% | 76.80% | **100.00% / 0.83% / 54.8%** | 100.0-100.0% | 0 | 100.00% / 4.64% | 1.000 / 0.995 |
| Patator | 6,933 | 100.00% | 57.39% | 0.10% | **57.38% / 0.87% / 40.0%** | 56.2-58.5% | 3 | 99.91% / 4.74% | 0.988 / 0.945 |
| Botnet | 736 | 100.00% | 95.92% | 5.98% | **58.83% / 0.84% / 41.5%** | 55.2-62.3% | 0 | 99.32% / 4.79% | 0.994 / 0.887 |
| WebAttack | 104 | 95.24% | 16.35% | 0.00% | **8.65% / 0.85% / 9.3%** | 4.6-15.6% | 0 | 99.04% / 4.70% | 0.986 / 0.977 |
| Infiltration (small n) | 36 | n/a | 91.67% | 91.67% | **97.22% / 0.86% / 53.3%** | 85.8-99.5% | 2 | 100.00% / 4.62% | 0.996 / 0.996 |


Reference model (all families seen in training):

| Family (seen in training) | Fused op1 recall | Supervised op1 recall |
|---|---:|---:|
| Botnet | 100.00% | 100.00% |
| DDoS | 100.00% | 100.00% |
| DoS | 100.00% | 100.00% |
| Patator | 100.00% | 100.00% |
| PortScan | 100.00% | 100.00% |
| WebAttack | 95.24% | 95.24% |
| benign test FPR | 0.84% | 0.93% |

## Cross-dataset CICIDS2017 <-> UNSW-NB15

Common features: log_duration_s, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, fwd_mean_size, bwd_mean_size, is_tcp, is_udp, pkt_share_fwd, byte_share_fwd, no_bwd_pkts.

Caveat: CICIDS packet lengths are payload bytes; UNSW sbytes/dbytes and smeansz/dmeansz include headers - a known definitional mismatch that no mapping can remove.


### cicids->unsw (trained on 427,809 source rows, 127,809 attacks)

| Normalisation | AUROC sup / anom | Supervised op1: pooled recall / FPR | Fused op1: pooled recall / FPR | Fused op5: pooled recall / FPR |
|---|---:|---:|---:|---:|
| unseen (thresholds from 150,000 source benign validation rows) | 0.443 / 0.608 | 17.35% / 12.56% | 16.33% / 10.70% | 24.70% / 64.42% |
| adapted_1pct_target_benign (thresholds from 3,512 TARGET benign calibration rows) | 0.874 / 0.743 | 80.99% / 0.57% | 81.68% / 0.75% | 81.68% / 4.44% |

Per-family recall, fused op5 (unseen / adapted): Analysis 86.9% / 75.8%; Backdoor 95.0% / 78.7%; DoS 91.7% / 75.7%; Exploits 70.2% / 35.8%; Fuzzers 68.0% / 25.1%; Generic 2.0% / 98.4%; Reconnaissance 75.0% / 49.1%; Shellcode 62.3% / 27.8%; Worms 41.9% / 4.7%


### unsw->cicids (trained on 217,016 source rows, 67,016 attacks)

| Normalisation | AUROC sup / anom | Supervised op1: pooled recall / FPR | Fused op1: pooled recall / FPR | Fused op5: pooled recall / FPR |
|---|---:|---:|---:|---:|
| unseen (thresholds from 70,360 source benign validation rows) | 0.128 / 0.808 | 5.61% / 66.91% | 92.74% / 78.09% | 100.00% / 100.00% |
| adapted_1pct_target_benign (thresholds from 15,826 TARGET benign calibration rows) | 0.425 / 0.882 | 0.55% / 1.17% | 0.55% / 1.17% | 0.69% / 5.30% |

Per-family recall, fused op5 (unseen / adapted): Botnet 100.0% / 5.6%; DDoS 100.0% / 0.0%; DoS 100.0% / 1.9%; Infiltration 100.0% / 5.6%; Patator 100.0% / 0.0%; PortScan 100.0% / 0.0%; WebAttack 100.0% / 86.5%



## Integrity

42 frozen production files were hashed when the protocol was frozen and re-hashed at the end of every sub-command; the run aborts on any change.
