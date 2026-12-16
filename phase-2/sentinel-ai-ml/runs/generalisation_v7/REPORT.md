# Phase 2 improvements v7 - leakage fix, connection-context features, fusion, cross-dataset calibration

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-07T16:07:44.851904+00:00; informed by v6 (generalisation_v6 results and duplicate audit (this is NOT a blind study)). Hybrid weights fixed: CICIDS {'random_forest': 0.5, 'xgboost': 0.25, 'dnn': 0.25}. op1 = 1% total benign-validation FPR (0.5% anomaly share), op1_a02 = 1% with 0.2% anomaly share, op5 = 5% (1% anomaly share).

## Verdict (written after reading the numbers)

**Best variant: v7 step 2 (leakage-fixed split + 6 connection-context features, supervised Hybrid at 1% FPR).** It is still research only: nothing is deployed, and the frozen v4 / UNSW v3 / Phase 4 files are unchanged (42 files re-hashed after every step).

1. **Step 1, leakage fix (CICIDS).**
   - What changed: rows de-duplicated on (feature vector, label); split by the exact feature vector instead of Flow ID.
   - Rows: 2,087,992 -> 1,703,416 unique. Only 7,465 of the 230,833 PortScan flows are distinct.
   - Seen-family recall stays 99.9-100% at ~1% FPR, so the v6 "seen" numbers were not driven by twins, except that PortScan's seen figure now rests on 7,465 unique flows.
   - Unseen at 1% FPR (supervised): PortScan 0.3% -> 9.5% and WebAttack 16.4% -> 49.0%, but Botnet 95.9% -> 15.9%. The v6 Botnet figure was not robust to the change of split and sample.
2. **Step 2, connection-context features (CICIDS)** - the main gain.
   - The features: counts over the last 100 flows of the same day of the same src IP, same dst IP, same src IP + dst port, same dst IP + src port, same src-dst pair, plus the dst-port concentration ratio. They mirror UNSW-NB15's ct_*_ltm features and need only the flow stream, so a live sensor can compute them.
   - Unseen-family recall at 1% FPR (supervised; benign test FPR 1.01-1.08%): DoS 100%, DDoS 100%, WebAttack 100% (104 rows), Botnet 96.7%, Infiltration 91.7% (36 rows, small n), PortScan 84.0%, Patator 83.7%.
   - Pooled unseen: recall 95.50%, FPR 1.04%, accuracy 98.49%, precision 93.63% (on this test mix).
   - At 5% FPR (fused): every family 95.8-100%.
   - Caveat: in CICIDS2017 most attacks come from one attacker host, so "many recent flows from the same source" is an unusually clean signal here. Attacks spread over many sources, or low-and-slow attacks, would weaken it. This is untested.
3. **Step 3, fusion with a 0.2% anomaly share.** It removes most of the recall the v6 fusion lost at 1% (step 2: Patator 67.6% with a 0.5% share -> 76.9% with 0.2%), but it never beats the supervised model alone at 1% (Patator 83.7%). The anomaly layer is worth having only at the 5% setting.
4. **Step 4, cross-dataset with header-inclusive bytes + context counts - mixed / negative.**
   - CICIDS -> UNSW, unseen:
     - Supervised AUROC rises from 0.443 (v6) to 0.864.
     - The fixed thresholds do not transfer: 95.6% recall at 70.3% FPR (1% setting).
     - With target-benign calibration, 1% of target benign gives 16.0% at 1.1% FPR, and 5% gives 14.0% at 1.2%. Both are worse than v6's 81.7% at 0.75%.
     - At the 5% setting it gives 80-81% at 4.9-5.0% FPR.
   - UNSW -> CICIDS still fails: supervised AUROC 0.20 unseen and 0.49 calibrated; 0.1-0.6% recall at 1-5% FPR.
   - Conclusion: a model trained on one of these datasets does not carry over to the other, even after feature harmonisation and a benign baseline from the target.
5. **Thesis-safe claim (CICIDS2017, within one network):** "With connection-context features and a leakage-free split, the Hybrid detects attack families never seen in training at 1% FPR: 7 of 7 families at 83.7-100% recall (pooled 95.5%). Detection does not transfer between CICIDS2017 and UNSW-NB15."
   - Do not claim zero-day detection on unknown networks.


## Pooled unseen-family results (CICIDS2017)

| Variant | Setting | Recall | FPR | Accuracy | Precision |
|---|---|---:|---:|---:|---:|
| step 1: leakage fix | 1%, supervised | 91.57% | 0.99% | 98.16% | 92.25% |
| step 1: leakage fix | 1%, fused (0.2% anomaly) | 91.55% | 0.98% | 98.17% | 92.34% |
| step 1: leakage fix | 5%, fused | 96.38% | 5.03% | 95.13% | 71.18% |
| step 2: + context features | 1%, supervised | 95.50% | 1.04% | 98.49% | 93.63% |
| step 2: + context features | 1%, fused (0.2% anomaly) | 95.25% | 1.03% | 98.46% | 93.67% |
| step 2: + context features | 5%, fused | 98.99% | 5.09% | 95.47% | 75.65% |

## CICIDS2017 leave-one-family-out - Step 1 - leakage-fixed split, 72 per-flow features

1,703,416 unique rows after de-duplication ({'rows_before_dedup': 2087992, 'rows_after_dedup': 1703416, 'rows_in_vector_groups_with_more_than_one_label': 312}). Family counts: Normal 1,421,770, DoS 171,228, DDoS 95,144, PortScan 7,465, Patator 6,933, Botnet 736, WebAttack 104, Infiltration 36.

Families with >= 100 rows: 6. Unseen-family recall (fused op1): median 35.89%, range 11.55%-100.00%; benign test FPR range 0.94%-1.00%.

| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | Fused op5: recall / FPR | AUROC sup / anom |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| DoS | 60,000 | 100.00% | 98.09% | 6.20% | **95.33% / 0.98% / 49.5%** | 95.2-95.5% | 506 | 99.98% / 5.05% | 0.998 / 0.939 |
| DDoS | 60,000 | 100.00% | 100.00% | 99.98% | **100.00% / 1.00% / 50.2%** | 100.0-100.0% | 0 | 100.00% / 5.13% | 1.000 / 0.997 |
| PortScan | 7,465 | 99.93% | 9.47% | 9.47% | **14.44% / 0.94% / 13.4%** | 13.7-15.3% | 574 | 35.20% / 5.01% | 0.787 / 0.974 |
| Patator | 6,933 | 99.93% | 59.30% | 14.99% | **57.33% / 0.97% / 37.3%** | 56.2-58.5% | 2 | 99.65% / 5.01% | 0.991 / 0.951 |
| Botnet | 736 | 100.00% | 15.90% | 5.98% | **11.55% / 0.98% / 10.7%** | 9.4-14.1% | 0 | 96.60% / 5.01% | 0.982 / 0.903 |
| WebAttack | 104 | 100.00% | 49.04% | 85.58% | **12.50% / 0.99% / 11.4%** | 7.5-20.2% | 0 | 99.04% / 5.02% | 0.989 / 0.966 |
| Infiltration (small n) | 36 | 100.00% | 88.89% | 91.67% | **94.44% / 0.93% / 50.7%** | 81.9-98.5% | 4 | 97.22% / 4.97% | 0.976 / 0.995 |


Reference model (all families seen in training):

| Family (seen in training) | Fused op1 recall | Supervised op1 recall |
|---|---:|---:|
| Botnet | 100.00% | 100.00% |
| DDoS | 100.00% | 100.00% |
| DoS | 100.00% | 100.00% |
| Infiltration | 100.00% | 100.00% |
| Patator | 99.93% | 100.00% |
| PortScan | 99.93% | 99.93% |
| WebAttack | 100.00% | 100.00% |
| benign test FPR | 0.95% | 0.96% |

## CICIDS2017 leave-one-family-out - Step 2 - leakage-fixed split + 6 connection-context features

1,888,897 unique rows after de-duplication ({'rows_before_dedup': 2087992, 'rows_after_dedup': 1888897, 'rows_in_vector_groups_with_more_than_one_label': 836}). Family counts: Normal 1,574,411, DoS 171,620, DDoS 95,144, PortScan 39,913, Patator 6,933, Botnet 736, WebAttack 104, Infiltration 36.

Families with >= 100 rows: 6. Unseen-family recall (fused op1): median 93.05%, range 67.55%-100.00%; benign test FPR range 0.98%-1.08%.

| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | Fused op5: recall / FPR | AUROC sup / anom |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| DoS | 60,000 | 100.00% | 100.00% | 9.36% | **99.95% / 1.08% / 48.3%** | 99.9-100.0% | 2 | 100.00% / 5.13% | 0.999 / 0.938 |
| DDoS | 60,000 | 100.00% | 100.00% | 85.05% | **100.00% / 1.02% / 49.9%** | 100.0-100.0% | 0 | 100.00% / 5.06% | 1.000 / 0.994 |
| PortScan | 39,913 | 100.00% | 84.02% | 15.56% | **83.25% / 1.05% / 44.4%** | 82.9-83.6% | 322 | 95.80% / 5.17% | 0.970 / 0.985 |
| Patator | 6,933 | 100.00% | 83.66% | 57.22% | **67.55% / 0.98% / 41.1%** | 66.4-68.6% | 8 | 99.86% / 5.07% | 0.994 / 0.967 |
| Botnet | 736 | 100.00% | 96.74% | 5.84% | **86.14% / 1.03% / 45.8%** | 83.5-88.5% | 0 | 99.59% / 5.10% | 0.994 / 0.896 |
| WebAttack | 104 | 100.00% | 100.00% | 15.38% | **100.00% / 1.01% / 50.1%** | 96.4-100.0% | 0 | 100.00% / 5.07% | 0.999 / 0.985 |
| Infiltration (small n) | 36 | 92.86% | 91.67% | 91.67% | **97.22% / 1.02% / 49.1%** | 85.8-99.5% | 2 | 97.22% / 5.03% | 0.990 / 0.996 |


Reference model (all families seen in training):

| Family (seen in training) | Fused op1 recall | Supervised op1 recall |
|---|---:|---:|
| Botnet | 100.00% | 100.00% |
| DDoS | 100.00% | 100.00% |
| DoS | 100.00% | 100.00% |
| Infiltration | 92.86% | 92.86% |
| Patator | 100.00% | 100.00% |
| PortScan | 100.00% | 100.00% |
| WebAttack | 100.00% | 100.00% |
| benign test FPR | 1.01% | 1.01% |

## Step 4 - cross-dataset CICIDS2017 <-> UNSW-NB15 (header-inclusive bytes + context counts)

Features: log_duration_s, fwd_pkts, bwd_pkts, fwd_bytes_hdr, bwd_bytes_hdr, fwd_mean_size_hdr, bwd_mean_size_hdr, is_tcp, is_udp, pkt_share_fwd, byte_share_fwd, no_bwd_pkts, ct_src, ct_dst, ct_src_dport, ct_dst_sport, ct_src_dst.


### cicids->unsw (trained on 427,809 rows)

| Mode | Threshold rows | AUROC sup / anom | Sup 1%: recall / FPR | Fused 1%: recall / FPR | Fused 5%: recall / FPR |
|---|---:|---:|---:|---:|---:|
| unseen | 150,000 | 0.864 / 0.731 | 95.61% / 70.27% | 96.51% / 63.62% | 99.92% / 85.09% |
| adapted_1pct_target_benign | 3,512 | 0.887 / 0.768 | 15.98% / 1.06% | 10.15% / 0.97% | 81.30% / 4.93% |
| adapted_5pct_target_benign | 17,558 | 0.889 / 0.797 | 14.02% / 1.17% | 10.71% / 1.04% | 79.84% / 5.04% |

### unsw->cicids (trained on 217,016 rows)

| Mode | Threshold rows | AUROC sup / anom | Sup 1%: recall / FPR | Fused 1%: recall / FPR | Fused 5%: recall / FPR |
|---|---:|---:|---:|---:|---:|
| unseen | 70,101 | 0.204 / 0.901 | 13.94% / 63.81% | 100.00% / 98.99% | 100.00% / 100.00% |
| adapted_1pct_target_benign | 15,826 | 0.491 / 0.860 | 0.11% / 0.95% | 0.11% / 0.95% | 0.56% / 5.02% |
| adapted_5pct_target_benign | 79,128 | 0.490 / 0.859 | 0.14% / 0.98% | 0.14% / 0.98% | 0.57% / 4.93% |

## Integrity

42 frozen production files hashed at protocol freeze and re-hashed after every sub-command; no change.
