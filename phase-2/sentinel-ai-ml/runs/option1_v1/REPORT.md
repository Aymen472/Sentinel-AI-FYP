# Phase 2 Option 1 - robust features, balanced 2017+2018 training, pre-registered external test, site adaptation

Status: **RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched**. Protocol frozen 2026-12-06T21:17:28.379935+00:00 (before any model in this study was trained). Cells are **recall / FPR / F1 / precision at 1% prevalence** of the fused decision (supervised OR IsolationForest), threshold rule: fused day-weighted validation FPR <= 5% on training days.

'Unseen' = normaliser from pooled benign TRAINING rows (primary). 'Adapted' = normaliser and thresholds refit on 1% / 5% of the target capture's BENIGN rows only (no attack labels), evaluated on the remaining rows; reported separately, never mixed with 'unseen'.

## Verdict (honest, written after reading the numbers)

**No Option 1 configuration is deployable. v4 stays the frozen production model with its documented limits. Nothing here changes Phase 2-7 numbers.**

1. **Robust features (step 1) - negative result, informative.**
   - Measured on benign traffic only, almost every packet-size feature shifts by KS 0.26-0.42 between the original and the corrected CICFlowMeter on the *same* 2017 flows.
   - Protocol, Down/Up ratio and minimum packet lengths are extractor-stable, but shift by 0.43-0.65 between the 2017 and 2018 networks.
   - The pre-declared rule therefore kept only 10 features, mostly flags and zero-payload indicators. That set cannot separate attacks:
     - 2017 LODO recall: 0-62%.
     - 2018 held-out days: 0.2-75% recall at 0-10% FPR.
     - External captures: 0-31% recall at 25-50% FPR.
   - The relaxed 38-feature variant is even more conservative: about 0% recall externally.
   - So "pick extractor-stable features" alone does not solve cross-dataset transfer for CICFlowMeter data.
2. **Balanced 2017+2018 training (step 2) helps on 2017 but not on 2018.**
   - The all-72 balanced ablation is the strongest internal result so far on held-out 2017 attack days. Recall / FPR:

     | Held-out 2017 day | all-72 balanced | v5 | 2017+2018 unbalanced (B1) |
     |---|---:|---:|---:|
     | Wednesday | 98.3% / 7.7% | 49.9% | 72.5% |
     | Thursday | 98.4% / 7.3% | 51.7% | 0.3% |
     | Friday | 99.7% / 6.7% | 29.6% | 62.2% |

   - But Tuesday (Patator) stays at 2.3%, and Monday FPR is 12.1%. Precision at 1% prevalence is only 11-13%.
   - On held-out 2018 days the same model fails: FPR 31-100%.
   - With pooled-reference normalisation the model confuses "2018 network" with "attack", so training on both years does not yet give year-invariance.
3. **Pre-registered external test (step 3, scored once) - not solved.**
   - The all-72 balanced model detects 58-99.99% of unseen reflection DDoS: Portmap 96.4%, DNS 99.8%, LDAP 99.99%, NTP 98.6%, SSDP 58.1%.
   - But it flags 24-37% of the few benign rows. Precision at 1% prevalence is 2-4%.
   - The earlier unbalanced 2017+2018 model with per-capture normalisation (B3: Portmap 86.5% / 9.0%) remains the best external result.
   - The baselines are no better:
     - stored v5: 1-67% recall at 34-59% FPR;
     - frozen v4: 0.03-3% recall at 18-49% FPR.
4. **Site adaptation (step 4) - unstable.**
   - Refitting the normaliser and thresholds on 1% / 5% of a capture's benign rows (no attack labels) sometimes rescues detection:
     - 2017 Wednesday (strict-10): 8.5% -> 84%;
     - Portmap (relaxed-38): 0% -> 99.7% at 2.8% FPR;
     - DNS (relaxed-38): 0% -> 94.6% at 3.4% FPR.
   - But it is not monotonic in the calibration size, and it often collapses recall: all-72 on NTP 98.6% -> 2%.
   - The CICDDoS2019 files contain only hundreds to a few thousand benign rows, so calibration sets are tiny and FPR estimates are wide (Wilson intervals in the tables below).
   - Adaptation is a promising deployment procedure (a short benign baseline per site), but it is not a validated one.
5. **Thesis-safe claim:** "A pre-registered cross-dataset study (CICIDS2017 + CSE-CIC-IDS2018 -> five CICDDoS2019 captures) shows that the extractor/network shift cannot be removed by feature selection alone. Balanced multi-dataset training raises unseen-attack recall (2017 LODO Wed/Thu/Fri 98-99.7%; external reflection DDoS 58-100%), but at false-positive rates (7-37%) that are not operationally usable. A short site-specific benign calibration is the most promising lever, but it is unstable with tiny calibration sets."

Caveats:
- The FPRs on CICDDoS2019 are measured on few benign rows: 755-14,271 per capture, see the external table.
- The 2018 rows are a stratified sample.
- The step-1 KS statistics used benign rows of 2018 days that are later held out (benign only, no attack labels).
- The relaxed-38 variant was declared after seeing those benign statistics, but before any training.
- SSDP was scored after the other captures because of its download, with identical frozen code.

## Step 1 - robust feature selection (benign rows only)

Rule: keep if KS(original vs corrected CICFlowMeter, 2017 benign) <= 0.25 AND KS(2017 vs 2018 benign) <= 0.3; top-up to 10. A-priori excluded categories: timing (23), rate (4), bulk (6), subflow (4), capture_specific (7).

**Strict selection (10):** Average Packet Size, RST Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, act_data_pkt_fwd, r_rst_per_pkt, i_fwd_zero_payload, i_bwd_zero_payload, i_no_bwd_packets

**Relaxed sensitivity (KS <= 0.35, 38):** Total Fwd Packets, Total Backward Packets, Total Length of Fwd Packets, Total Length of Bwd Packets, Fwd Packet Length Std, Bwd Packet Length Max, Bwd Packet Length Mean, Bwd Packet Length Std, Max Packet Length, Packet Length Std, Packet Length Variance, Average Packet Size, Avg Bwd Segment Size, Fwd PSH Flags, Bwd PSH Flags, FIN Flag Count, SYN Flag Count, RST Flag Count, PSH Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, act_data_pkt_fwd, r_fwd_byte_share, r_bwd_bytes_per_pkt, r_bytes_per_pkt, r_pkt_len_cv, r_fwd_len_cv, r_bwd_len_cv, r_fin_per_pkt, r_syn_per_pkt, r_rst_per_pkt, r_psh_per_pkt, r_fwd_max_over_mean, r_max_len_over_mean, i_fwd_zero_payload, i_bwd_zero_payload, i_no_bwd_packets

| Feature | Kind | KS extractor | KS 2017->2018 | KS original-2017 vs 2018 | Decision |
|---|---|---:|---:|---:|---|
| Fwd URG Flags | raw | 0.000 | 0.000 | 0.000 | dropped: constant in all benign samples |
| Bwd URG Flags | raw | 0.000 | 0.000 | 0.000 | dropped: constant in all benign samples |
| CWE Flag Count | raw | 0.001 | 0.001 | 0.000 | kept: stable across extractors and years |
| i_fwd_zero_payload | indicator | 0.103 | 0.139 | 0.036 | kept: stable across extractors and years |
| RST Flag Count | raw | 0.091 | 0.144 | 0.235 | kept: stable across extractors and years |
| i_no_bwd_packets | indicator | 0.051 | 0.151 | 0.100 | kept: stable across extractors and years |
| r_rst_per_pkt | derived ratio | 0.091 | 0.161 | 0.235 | kept: stable across extractors and years |
| i_bwd_zero_payload | indicator | 0.140 | 0.176 | 0.035 | kept: stable across extractors and years |
| URG Flag Count | raw | 0.222 | 0.038 | 0.184 | kept: stable across extractors and years |
| act_data_pkt_fwd | raw | 0.228 | 0.134 | 0.148 | kept: stable across extractors and years |
| ECE Flag Count | raw | 0.000 | 0.235 | 0.235 | kept: stable across extractors and years |
| Average Packet Size | raw | 0.265 | 0.252 | 0.426 | kept (top-up to minimum): extractor shift KS=0.265 > 0.25 |
| Bwd Packet Length Mean | raw | 0.276 | 0.176 | 0.256 | dropped: extractor shift KS=0.276 > 0.25 |
| Avg Bwd Segment Size | raw | 0.276 | 0.176 | 0.256 | dropped: extractor shift KS=0.276 > 0.25 |
| r_bwd_bytes_per_pkt | derived ratio | 0.276 | 0.176 | 0.256 | dropped: extractor shift KS=0.276 > 0.25 |
| Total Length of Bwd Packets | raw | 0.276 | 0.178 | 0.340 | dropped: extractor shift KS=0.276 > 0.25 |
| r_bytes_per_pkt | derived ratio | 0.278 | 0.244 | 0.436 | dropped: extractor shift KS=0.278 > 0.25 |
| r_fwd_max_over_mean | derived ratio | 0.281 | 0.291 | 0.553 | dropped: extractor shift KS=0.281 > 0.25 |
| r_fwd_len_cv | derived ratio | 0.279 | 0.291 | 0.552 | dropped: extractor shift KS=0.279 > 0.25 |
| Total Backward Packets | raw | 0.291 | 0.192 | 0.355 | dropped: extractor shift KS=0.291 > 0.25 |
| Bwd Packet Length Max | raw | 0.292 | 0.255 | 0.503 | dropped: extractor shift KS=0.292 > 0.25 |
| Max Packet Length | raw | 0.293 | 0.252 | 0.502 | dropped: extractor shift KS=0.293 > 0.25 |
| r_max_len_over_mean | derived ratio | 0.262 | 0.298 | 0.525 | dropped: extractor shift KS=0.262 > 0.25 |
| Bwd Packet Length Std | raw | 0.302 | 0.282 | 0.536 | dropped: extractor shift KS=0.302 > 0.25 |
| r_psh_per_pkt | derived ratio | 0.303 | 0.253 | 0.384 | dropped: extractor shift KS=0.303 > 0.25 |
| Total Fwd Packets | raw | 0.307 | 0.227 | 0.520 | dropped: extractor shift KS=0.307 > 0.25 |
| r_bwd_len_cv | derived ratio | 0.302 | 0.308 | 0.534 | dropped: extractor shift KS=0.302 > 0.25; 2017->2018 benign shift KS=0.308 > 0.3 |
| FIN Flag Count | raw | 0.299 | 0.309 | 0.038 | dropped: extractor shift KS=0.299 > 0.25; 2017->2018 benign shift KS=0.309 > 0.3 |
| r_fin_per_pkt | derived ratio | 0.270 | 0.309 | 0.038 | dropped: extractor shift KS=0.270 > 0.25; 2017->2018 benign shift KS=0.309 > 0.3 |
| r_pkt_len_cv | derived ratio | 0.261 | 0.309 | 0.530 | dropped: extractor shift KS=0.261 > 0.25; 2017->2018 benign shift KS=0.309 > 0.3 |
| Fwd PSH Flags | raw | 0.310 | 0.295 | 0.015 | dropped: extractor shift KS=0.310 > 0.25 |
| r_syn_per_pkt | derived ratio | 0.316 | 0.300 | 0.015 | dropped: extractor shift KS=0.316 > 0.25; 2017->2018 benign shift KS=0.300 > 0.3 |
| Total Length of Fwd Packets | raw | 0.286 | 0.319 | 0.489 | dropped: extractor shift KS=0.286 > 0.25; 2017->2018 benign shift KS=0.319 > 0.3 |
| r_fwd_byte_share | derived ratio | 0.103 | 0.319 | 0.302 | dropped: 2017->2018 benign shift KS=0.319 > 0.3 |
| Bwd PSH Flags | raw | 0.319 | 0.319 | 0.000 | dropped: extractor shift KS=0.319 > 0.25; 2017->2018 benign shift KS=0.319 > 0.3 |
| PSH Flag Count | raw | 0.322 | 0.322 | 0.384 | dropped: extractor shift KS=0.322 > 0.25; 2017->2018 benign shift KS=0.322 > 0.3 |
| SYN Flag Count | raw | 0.325 | 0.325 | 0.015 | dropped: extractor shift KS=0.325 > 0.25; 2017->2018 benign shift KS=0.325 > 0.3 |
| Packet Length Std | raw | 0.347 | 0.253 | 0.482 | dropped: extractor shift KS=0.347 > 0.25 |
| Packet Length Variance | raw | 0.347 | 0.253 | 0.482 | dropped: extractor shift KS=0.347 > 0.25 |
| Fwd Packet Length Std | raw | 0.279 | 0.349 | 0.558 | dropped: extractor shift KS=0.279 > 0.25; 2017->2018 benign shift KS=0.349 > 0.3 |
| Packet Length Mean | raw | 0.351 | 0.214 | 0.440 | dropped: extractor shift KS=0.351 > 0.25 |
| r_ack_per_pkt | derived ratio | 0.361 | 0.361 | 0.097 | dropped: extractor shift KS=0.361 > 0.25; 2017->2018 benign shift KS=0.361 > 0.3 |
| ACK Flag Count | raw | 0.362 | 0.362 | 0.072 | dropped: extractor shift KS=0.362 > 0.25; 2017->2018 benign shift KS=0.362 > 0.3 |
| Fwd Packet Length Mean | raw | 0.325 | 0.371 | 0.470 | dropped: extractor shift KS=0.325 > 0.25; 2017->2018 benign shift KS=0.371 > 0.3 |
| Avg Fwd Segment Size | raw | 0.325 | 0.371 | 0.470 | dropped: extractor shift KS=0.325 > 0.25; 2017->2018 benign shift KS=0.371 > 0.3 |
| r_fwd_bytes_per_pkt | derived ratio | 0.325 | 0.371 | 0.470 | dropped: extractor shift KS=0.325 > 0.25; 2017->2018 benign shift KS=0.371 > 0.3 |
| r_fwd_data_pkt_share | derived ratio | 0.179 | 0.381 | 0.504 | dropped: 2017->2018 benign shift KS=0.381 > 0.3 |
| Fwd Packet Length Max | raw | 0.416 | 0.359 | 0.532 | dropped: extractor shift KS=0.416 > 0.25; 2017->2018 benign shift KS=0.359 > 0.3 |
| r_fwd_pkt_share | derived ratio | 0.107 | 0.428 | 0.498 | dropped: 2017->2018 benign shift KS=0.428 > 0.3 |
| Protocol | raw | 0.002 | 0.431 | 0.433 | dropped: 2017->2018 benign shift KS=0.431 > 0.3 |
| Bwd Packet Length Min | raw | 0.143 | 0.432 | 0.575 | dropped: 2017->2018 benign shift KS=0.432 > 0.3 |
| Fwd Packet Length Min | raw | 0.170 | 0.434 | 0.601 | dropped: 2017->2018 benign shift KS=0.434 > 0.3 |
| Min Packet Length | raw | 0.168 | 0.435 | 0.599 | dropped: 2017->2018 benign shift KS=0.435 > 0.3 |
| Down/Up Ratio | raw | 0.147 | 0.646 | 0.498 | dropped: 2017->2018 benign shift KS=0.646 > 0.3 |

## Step 2 - balanced 2017+2018 training (unseen, primary)

### Leave-one-2017-day-out (training: other 2017 days + all six 2018 days)

| Held-out day | strict-10 | relaxed-38 | all-72 (ablation) | 2017+2018 unbalanced, 72 f. (B1) | v5 (2017 only; rec/FPR/F1) | v4 frozen (rec/FPR/F1) |
|---|---:|---:|---:|---:|---:|---:|
| monday | n/a / 1.97% / n/a / n/a | n/a / 0.84% / n/a / n/a | n/a / 12.08% / n/a / n/a | n/a / 0.19% / n/a / n/a | n/a / 3.84% / n/a | n/a / 31.75% / n/a |
| tuesday | 0.00% / 5.22% / 0.000 / 0.00% | 0.00% / 0.40% / 0.000 / 0.00% | 2.25% / 5.54% / 0.013 / 0.41% | 0.00% / 0.08% / 0.000 / 0.00% | 0.07% / 0.60% / 0.001 | 100.00% / 29.92% / 0.128 |
| wednesday | 8.46% / 1.16% / 0.153 / 6.84% | 0.01% / 0.14% / 0.000 / 0.06% | 98.26% / 7.72% / 0.924 / 11.39% | 72.46% / 3.89% / 0.807 / 15.84% | 49.88% / 1.91% / 0.650 | 100.00% / 29.28% / 0.786 |
| thursday | 55.31% / 1.79% / 0.681 / 23.82% | 33.34% / 1.11% / 0.484 / 23.23% | 98.41% / 7.25% / 0.865 / 12.06% | 0.30% / 0.14% / 0.006 / 2.16% | 51.69% / 13.12% / 0.506 | 99.55% / 29.19% / 0.629 |
| friday | 62.35% / 1.99% / 0.758 / 24.08% | 36.05% / 1.30% / 0.524 / 21.83% | 99.68% / 6.67% / 0.962 / 13.11% | 62.24% / 0.67% / 0.764 / 48.26% | 29.64% / 16.89% / 0.399 | 100.00% / 28.29% / 0.862 |

### Leave-one-2018-day-out (training: all 2017 + other five 2018 days)

| Held-out day | strict-10 | relaxed-38 | all-72 (ablation) | 2017+2018 unbalanced, 72 f. (B2) | v5 2017-only -> 2018 (A) |
|---|---:|---:|---:|---:|---:|
| cse_14-02 | 74.97% / 9.99% / 0.800 / 7.05% | 50.01% / 2.84% / 0.651 / 15.12% | 74.28% / 30.63% / 0.699 / 2.39% | 39.22% / 13.27% / 0.503 / 2.90% | 97.99% / 49.50% / 0.754 / 1.96% |
| cse_15-02 | 10.11% / 8.03% / 0.152 / 1.26% | 4.25% / 4.59% / 0.072 / 0.93% | 44.45% / 36.01% / 0.359 / 1.23% | 0.27% / 3.56% / 0.005 / 0.08% | 87.29% / 59.07% / 0.490 / 1.47% |
| cse_16-02 | 48.17% / 4.17% / 0.628 / 10.44% | 0.00% / 0.00% / 0.000 / n/a | 97.46% / 98.05% / 0.609 / 0.99% | 18.59% / 0.14% / 0.313 / 57.29% | 50.89% / 4.12% / 0.652 / 11.10% |
| cse_21-02 | 2.79% / 0.01% / 0.054 / 80.88% | 23.21% / 99.40% / 0.127 / 0.24% | 98.16% / 99.89% / 0.445 / 0.98% | 59.86% / 95.02% / 0.306 / 0.63% | 78.47% / 99.55% / 0.373 / 0.79% |
| cse_23-02 | 1.59% / 5.07% / 0.002 / 0.32% | 68.02% / 28.79% / 0.017 / 2.33% | 50.88% / 38.75% / 0.010 / 1.31% | 85.87% / 41.52% / 0.015 / 2.05% | 94.35% / 47.32% / 0.015 / 1.97% |
| cse_02-03 | 0.22% / 5.75% / 0.004 / 0.04% | 0.02% / 2.63% / 0.000 / 0.01% | 70.71% / 42.89% / 0.509 / 1.64% | 49.79% / 12.43% / 0.551 / 3.89% | 99.93% / 47.70% / 0.626 / 2.07% |

## Step 3 - pre-registered external test (CICDDoS2019; evaluated once, never tuned)

| Capture | Rows (benign / attack kept) | strict-10 | relaxed-38 | all-72 (ablation) | v5 stored (rec/FPR/F1/P@1%) | v4 frozen (rec/FPR/F1/P@1%) |
|---|---|---:|---:|---:|---:|---:|
| portmap | 4,697 / 177,197 | 1.53% / 25.36% / 0.030 / 0.06% | 0.00% / 0.23% / 0.000 / 0.01% | 96.41% / 25.36% / 0.978 / 3.70% | 15.61% / 34.47% / 0.268 / 0.46% | 0.29% / 18.29% / 0.006 / 0.02% |
| drdos_dns | 3,354 / 193,629 | 0.90% / 40.85% / 0.018 / 0.02% | 0.00% / 0.39% / 0.000 / 0.00% | 99.84% / 29.70% / 0.997 / 3.28% | 1.04% / 55.13% / 0.020 / 0.02% | 0.14% / 36.52% / 0.003 / 0.00% |
| drdos_ldap | 1,592 / 196,181 | 0.01% / 50.19% / 0.000 / 0.00% | 0.00% / 0.06% / 0.000 / 0.00% | 99.99% / 36.93% / 0.998 / 2.66% | 1.24% / 58.86% / 0.024 / 0.02% | 0.03% / 48.56% / 0.001 / 0.00% |
| drdos_ntp | 14,271 / 199,282 | 9.05% / 39.28% / 0.162 / 0.23% | 0.00% / 0.17% / 0.000 / 0.00% | 98.63% / 23.61% / 0.985 / 4.05% | 47.43% / 54.28% / 0.627 / 0.88% | 3.13% / 29.31% / 0.059 / 0.11% |
| drdos_ssdp (appendix*) | 755 / 196,860 | 30.61% / 43.71% / 0.468 / 0.70% | 0.00% / 0.00% / 0.000 / n/a | 58.06% / 29.01% / 0.734 / 1.98% | 66.77% / 56.42% / 0.800 / 1.18% | 0.11% / 46.49% / 0.002 / 0.00% |

\* DrDoS_SSDP was still downloading when the external test started, so it was scored afterwards with the identical frozen design (option1_run_external_subset.py, code unchanged; final-model thresholds and validation statistics, excluding wall-clock fit time, identical to the main run: True). It was pre-registered in protocol.json and scored once.


Reference: earlier 2017+2018 unbalanced 72-feature model with per-capture normalisation (B3) on Portmap: 86.53% / 9.01% / 0.927 / 8.85%.

FPR on these captures rests on few benign rows; 95% Wilson intervals of the fused FPR (unseen):

- portmap: strict-10 24.13%-26.62%; relaxed-38 0.13%-0.42%; all-72 (ablation) 24.13%-26.62%
- drdos_dns: strict-10 39.19%-42.52%; relaxed-38 0.23%-0.66%; all-72 (ablation) 28.17%-31.26%
- drdos_ldap: strict-10 47.73%-52.64%; relaxed-38 0.01%-0.35%; all-72 (ablation) 34.60%-39.33%
- drdos_ntp: strict-10 38.48%-40.08%; relaxed-38 0.11%-0.25%; all-72 (ablation) 22.92%-24.32%
- drdos_ssdp: strict-10 40.21%-47.27%; relaxed-38 0.00%-0.51%; all-72 (ablation) 25.88%-32.34%

## Step 4 - site adaptation ('adapted', reported separately from 'unseen')

Mean (sd) over repeats; calibration = random benign rows of the target; evaluation on all remaining rows.

| Feature set | Test set | Unseen rec / FPR | Adapted 1%: rec / FPR / P@1% | Adapted 5%: rec / FPR / P@1% | Calibration benign rows (1% / 5%) |
|---|---|---:|---:|---:|---|
| strict-10 | monday | n/a / 1.97% | n/a / 4.49% (0.2) / n/a | n/a / 4.99% (0.1) / n/a | 3716 / 18581 |
| strict-10 | tuesday | 0.00% / 5.22% | 38.17% (26.9) / 4.95% (0.2) / 6.89% | 57.17% (0.0) / 4.90% (0.1) / 10.55% | 3151 / 15755 |
| strict-10 | wednesday | 8.46% / 1.16% | 83.97% (1.0) / 4.97% (0.2) / 14.61% | 84.61% (1.2) / 5.02% (0.4) / 14.60% | 3191 / 15956 |
| strict-10 | thursday | 55.31% / 1.79% | 54.96% (0.0) / 5.18% (0.4) / 9.72% | 54.95% (0.0) / 4.83% (0.2) / 10.32% | 2882 / 14409 |
| strict-10 | friday | 62.35% / 1.99% | 99.66% (0.0) / 5.06% (0.3) / 16.63% | 99.64% (0.0) / 5.10% (0.1) / 16.48% | 2885 / 14427 |
| strict-10 | cse_14-02 | 74.97% / 9.99% | 0.00% (0.0) / 0.81% (0.4) / 0.00% | 0.00% (0.0) / 0.52% (0.0) / 0.00% | 1500 / 7500 |
| strict-10 | cse_15-02 | 10.11% / 8.03% | 1.52% (1.0) / 3.90% (0.2) / 0.38% | 0.82% (1.0) / 4.00% (0.0) / 0.20% | 1500 / 7500 |
| strict-10 | cse_16-02 | 48.17% / 4.17% | 64.22% (23.8) / 4.49% (0.7) / 12.29% | 47.52% (0.0) / 4.67% (0.1) / 9.32% | 1500 / 7500 |
| strict-10 | cse_21-02 | 2.79% / 0.01% | 76.98% (0.1) / 1.48% (0.6) / 37.85% | 76.89% (0.1) / 1.05% (0.6) / 46.75% | 1500 / 7500 |
| strict-10 | cse_23-02 | 1.59% / 5.07% | 0.88% (0.0) / 4.22% (0.0) / 0.21% | 0.88% (0.0) / 4.16% (0.1) / 0.21% | 1500 / 7500 |
| strict-10 | cse_02-03 | 0.22% / 5.75% | 0.09% (0.0) / 1.48% (0.2) / 0.06% | 0.46% (0.1) / 2.48% (0.1) / 0.19% | 1500 / 7500 |
| strict-10 | portmap | 1.53% / 25.36% | 39.87% (48.8) / 7.25% (3.8) / 3.47% | 0.15% (0.2) / 4.68% (1.5) / 0.03% | 47 / 235 |
| strict-10 | drdos_dns | 0.90% / 40.85% | 36.95% (45.4) / 8.39% (6.2) / 2.46% | 0.13% (0.2) / 3.66% (2.0) / 0.04% | 34 / 168 |
| strict-10 | drdos_ldap | 0.01% / 50.19% | 59.70% (48.7) / 10.52% (6.8) / 10.83% | 39.90% (48.9) / 2.31% (1.5) / 15.65% | 16 / 80 |
| strict-10 | drdos_ntp | 9.05% / 39.28% | 0.09% (0.1) / 4.48% (2.0) / 0.03% | 0.10% (0.1) / 5.05% (1.1) / 0.02% | 143 / 714 |
| strict-10 | drdos_ssdp | 30.61% / 43.71% | 33.34% (37.8) / 22.81% (14.4) / 1.86% | 0.00% (0.0) / 6.08% (4.2) / 0.00% | 8 / 38 |
| relaxed-38 | monday | n/a / 0.84% | n/a / 5.02% (0.4) / n/a | n/a / 4.71% (0.3) / n/a | 3716 / 18581 |
| relaxed-38 | tuesday | 0.00% / 0.40% | 57.30% (0.0) / 5.22% (0.3) / 9.99% | 57.34% (0.0) / 4.85% (0.1) / 10.67% | 3151 / 15755 |
| relaxed-38 | wednesday | 0.01% / 0.14% | 91.67% (6.3) / 4.90% (0.5) / 15.95% | 92.34% (3.7) / 4.88% (0.1) / 16.04% | 3191 / 15956 |
| relaxed-38 | thursday | 33.34% / 1.11% | 98.81% (0.1) / 5.22% (0.6) / 16.17% | 98.94% (0.0) / 5.07% (0.1) / 16.47% | 2882 / 14409 |
| relaxed-38 | friday | 36.05% / 1.30% | 78.83% (29.3) / 4.85% (0.3) / 14.06% | 78.77% (29.2) / 5.04% (0.1) / 13.49% | 2885 / 14427 |
| relaxed-38 | cse_14-02 | 50.01% / 2.84% | 50.08% (0.0) / 1.21% (0.7) / 33.64% | 50.11% (0.0) / 1.64% (0.6) / 26.34% | 1500 / 7500 |
| relaxed-38 | cse_15-02 | 4.25% / 4.59% | 3.62% (2.3) / 4.64% (0.3) / 0.80% | 1.00% (0.5) / 4.04% (0.8) / 0.23% | 1500 / 7500 |
| relaxed-38 | cse_16-02 | 0.00% / 0.00% | 100.00% (0.0) / 5.13% (0.9) / 16.76% | 100.00% (0.0) / 4.80% (0.2) / 17.41% | 1500 / 7500 |
| relaxed-38 | cse_21-02 | 23.21% / 99.40% | 100.00% (0.0) / 3.83% (0.0) / 20.89% | 100.00% (0.0) / 3.19% (0.9) / 25.41% | 1500 / 7500 |
| relaxed-38 | cse_23-02 | 68.02% / 28.79% | 25.85% (0.5) / 4.75% (0.3) / 5.22% | 25.56% (0.2) / 4.73% (0.1) / 5.18% | 1500 / 7500 |
| relaxed-38 | cse_02-03 | 0.02% / 2.63% | 16.36% (22.7) / 1.53% (0.1) / 9.01% | 48.70% (0.8) / 5.14% (0.1) / 8.73% | 1500 / 7500 |
| relaxed-38 | portmap | 0.00% / 0.23% | 79.79% (39.6) / 6.43% (3.0) / 14.20% | 99.66% (0.0) / 2.78% (0.3) / 26.72% | 47 / 235 |
| relaxed-38 | drdos_dns | 0.00% / 0.39% | 95.93% (2.3) / 9.61% (2.7) / 9.91% | 94.59% (0.4) / 3.41% (0.2) / 21.89% | 34 / 168 |
| relaxed-38 | drdos_ldap | 0.00% / 0.06% | 19.99% (40.0) / 12.89% (5.1) / 1.27% | 60.00% (49.0) / 6.84% (1.6) / 7.42% | 16 / 80 |
| relaxed-38 | drdos_ntp | 0.00% / 0.17% | 27.47% (26.7) / 4.87% (0.8) / 5.01% | 3.98% (4.3) / 4.36% (1.0) / 1.05% | 143 / 714 |
| relaxed-38 | drdos_ssdp | 0.00% / 0.00% | 40.94% (48.2) / 31.94% (23.4) / 0.73% | 8.66% (13.4) / 10.96% (4.9) / 4.20% | 8 / 38 |
| all-72 (ablation) | monday | n/a / 12.08% | n/a / 5.33% (0.2) / n/a | n/a / 5.06% (0.1) / n/a | 3716 / 18581 |
| all-72 (ablation) | tuesday | 2.25% / 5.54% | 32.51% (22.2) / 4.77% (0.2) / 6.27% | 45.49% (11.8) / 5.02% (0.2) / 8.30% | 3151 / 15755 |
| all-72 (ablation) | wednesday | 98.26% / 7.72% | 99.57% (0.2) / 5.31% (0.1) / 15.92% | 99.27% (0.1) / 5.13% (0.2) / 16.37% | 3191 / 15956 |
| all-72 (ablation) | thursday | 98.41% / 7.25% | 67.52% (12.8) / 5.43% (0.7) / 11.14% | 59.28% (14.0) / 4.89% (0.2) / 10.80% | 2882 / 14409 |
| all-72 (ablation) | friday | 99.68% / 6.67% | 99.65% (0.1) / 5.27% (0.1) / 16.05% | 99.65% (0.0) / 5.03% (0.0) / 16.67% | 2885 / 14427 |
| all-72 (ablation) | cse_14-02 | 74.28% / 30.63% | 0.05% (0.0) / 4.98% (0.3) / 0.01% | 1.05% (0.5) / 5.19% (0.2) / 0.20% | 1500 / 7500 |
| all-72 (ablation) | cse_15-02 | 44.45% / 36.01% | 5.10% (3.7) / 4.75% (0.1) / 1.05% | 4.48% (3.0) / 4.95% (0.2) / 0.91% | 1500 / 7500 |
| all-72 (ablation) | cse_16-02 | 97.46% / 98.05% | 80.73% (22.6) / 4.72% (0.8) / 14.47% | 93.19% (0.0) / 4.85% (0.3) / 16.30% | 1500 / 7500 |
| all-72 (ablation) | cse_21-02 | 98.16% / 99.89% | 100.00% (0.0) / 5.15% (0.5) / 16.50% | 100.00% (0.0) / 5.01% (0.3) / 16.81% | 1500 / 7500 |
| all-72 (ablation) | cse_23-02 | 50.88% / 38.75% | 34.98% (0.9) / 5.63% (0.1) / 5.90% | 35.51% (1.0) / 4.73% (0.1) / 7.06% | 1500 / 7500 |
| all-72 (ablation) | cse_02-03 | 70.71% / 42.89% | 3.77% (3.8) / 5.32% (0.5) / 0.77% | 1.92% (2.3) / 4.65% (0.2) / 0.40% | 1500 / 7500 |
| all-72 (ablation) | portmap | 96.41% / 25.36% | 15.52% (30.9) / 8.07% (4.0) / 0.96% | 0.09% (0.0) / 4.94% (1.9) / 0.02% | 47 / 235 |
| all-72 (ablation) | drdos_dns | 99.84% / 29.70% | 55.89% (45.9) / 8.20% (4.7) / 7.67% | 63.24% (32.2) / 6.40% (0.8) / 8.57% | 34 / 168 |
| all-72 (ablation) | drdos_ldap | 99.99% / 36.93% | 19.84% (39.7) / 10.53% (7.1) / 0.92% | 39.41% (48.3) / 7.51% (2.1) / 4.57% | 16 / 80 |
| all-72 (ablation) | drdos_ntp | 98.63% / 23.61% | 2.76% (1.3) / 4.26% (0.9) / 0.64% | 2.08% (1.5) / 4.60% (0.6) / 0.42% | 143 / 714 |
| all-72 (ablation) | drdos_ssdp | 58.06% / 29.01% | 19.96% (39.9) / 21.42% (9.3) / 0.53% | 0.76% (1.0) / 8.40% (2.2) / 0.09% | 8 / 38 |

## Secondary - transductive per-capture normalisation (label-free, v5 convention)

| Feature set | Test set | recall / FPR / F1 / P@1% |
|---|---|---:|
| strict-10 | monday | n/a / 2.93% / n/a / n/a |
| strict-10 | tuesday | 0.00% / 2.74% / 0.000 / 0.00% |
| strict-10 | wednesday | 53.01% / 7.66% / 0.634 / 6.53% |
| strict-10 | thursday | 55.16% / 1.78% / 0.680 / 23.84% |
| strict-10 | friday | 62.31% / 1.46% / 0.760 / 30.05% |
| strict-10 | cse_14-02 | 0.00% / 3.05% / 0.000 / 0.00% |
| strict-10 | cse_15-02 | 0.19% / 5.58% / 0.003 / 0.03% |
| strict-10 | cse_16-02 | 0.00% / 0.56% / 0.000 / 0.00% |
| strict-10 | cse_21-02 | 76.75% / 0.16% / 0.867 / 82.83% |
| strict-10 | cse_23-02 | 0.88% / 0.88% / 0.005 / 1.01% |
| strict-10 | cse_02-03 | 49.91% / 18.67% / 0.508 / 2.63% |
| strict-10 | portmap | 0.05% / 31.49% / 0.001 / 0.00% |
| strict-10 | drdos_dns | 0.96% / 44.93% / 0.019 / 0.02% |
| strict-10 | drdos_ldap | 0.01% / 33.42% / 0.000 / 0.00% |
| strict-10 | drdos_ntp | 3.49% / 41.03% / 0.066 / 0.09% |
| strict-10 | drdos_ssdp | 0.22% / 39.74% / 0.004 / 0.01% |
| relaxed-38 | monday | n/a / 0.54% / n/a / n/a |
| relaxed-38 | tuesday | 0.00% / 1.30% / 0.000 / 0.00% |
| relaxed-38 | wednesday | 0.00% / 0.01% / 0.000 / 0.00% |
| relaxed-38 | thursday | 0.39% / 3.02% / 0.007 / 0.13% |
| relaxed-38 | friday | 0.00% / 0.01% / 0.000 / 0.05% |
| relaxed-38 | cse_14-02 | 0.00% / 0.00% / 0.000 / n/a |
| relaxed-38 | cse_15-02 | 0.00% / 0.00% / 0.000 / 0.00% |
| relaxed-38 | cse_16-02 | 0.00% / 0.00% / 0.000 / n/a |
| relaxed-38 | cse_21-02 | 100.00% / 0.61% / 0.993 / 62.35% |
| relaxed-38 | cse_23-02 | 1.41% / 4.27% / 0.002 / 0.33% |
| relaxed-38 | cse_02-03 | 0.00% / 0.00% / 0.000 / n/a |
| relaxed-38 | portmap | 0.00% / 2.85% / 0.000 / 0.00% |
| relaxed-38 | drdos_dns | 0.01% / 11.48% / 0.000 / 0.00% |
| relaxed-38 | drdos_ldap | 0.00% / 4.02% / 0.000 / 0.00% |
| relaxed-38 | drdos_ntp | 0.03% / 21.04% / 0.001 / 0.00% |
| relaxed-38 | drdos_ssdp | 0.00% / 25.03% / 0.000 / 0.00% |
| all-72 (ablation) | monday | n/a / 8.34% / n/a / n/a |
| all-72 (ablation) | tuesday | 0.61% / 4.02% / 0.004 / 0.15% |
| all-72 (ablation) | wednesday | 2.52% / 7.29% / 0.043 / 0.35% |
| all-72 (ablation) | thursday | 82.32% / 28.41% / 0.556 / 2.84% |
| all-72 (ablation) | friday | 74.17% / 8.70% / 0.806 / 7.93% |
| all-72 (ablation) | cse_14-02 | 39.23% / 6.83% / 0.531 / 5.48% |
| all-72 (ablation) | cse_15-02 | 29.87% / 28.16% / 0.284 / 1.06% |
| all-72 (ablation) | cse_16-02 | 39.60% / 0.01% / 0.567 / 98.68% |
| all-72 (ablation) | cse_21-02 | 100.00% / 0.62% / 0.993 / 61.99% |
| all-72 (ablation) | cse_23-02 | 16.61% / 12.16% / 0.010 / 1.36% |
| all-72 (ablation) | cse_02-03 | 98.19% / 7.77% / 0.902 / 11.32% |
| all-72 (ablation) | portmap | 0.32% / 37.81% / 0.006 / 0.01% |
| all-72 (ablation) | drdos_dns | 5.25% / 87.42% / 0.098 / 0.06% |
| all-72 (ablation) | drdos_ldap | 0.09% / 53.20% / 0.002 / 0.00% |
| all-72 (ablation) | drdos_ntp | 1.12% / 33.25% / 0.022 / 0.03% |
| all-72 (ablation) | drdos_ssdp | 79.46% / 48.87% / 0.885 / 1.62% |

## Per-label recall (unseen, fused)

| Feature set | Test set | Label | Rows | Recall | Unseen family? |
|---|---|---|---:|---:|---|
| strict-10 | tuesday | FTP-Patator | 3,972 | 0.00% |  |
| strict-10 | tuesday | SSH-Patator | 2,961 | 0.00% |  |
| strict-10 | wednesday | DoS GoldenEye | 7,567 | 40.66% |  |
| strict-10 | wednesday | DoS Hulk | 158,468 | 7.11% |  |
| strict-10 | wednesday | DoS Slowhttptest | 1,740 | 3.68% |  |
| strict-10 | wednesday | DoS Slowloris | 3,859 | 2.80% |  |
| strict-10 | wednesday | Heartbleed | 11 | 0.00% | yes |
| strict-10 | thursday | Infiltration | 36 | 44.44% | yes |
| strict-10 | thursday | Infiltration - Portscan | 71,767 | 55.40% | yes |
| strict-10 | thursday | Web Attack - Brute Force | 73 | 0.00% |  |
| strict-10 | thursday | Web Attack - SQL Injection | 13 | 0.00% |  |
| strict-10 | thursday | Web Attack - XSS | 18 | 0.00% |  |
| strict-10 | friday | Botnet | 736 | 0.00% |  |
| strict-10 | friday | DDoS | 95,144 | 0.12% |  |
| strict-10 | friday | Portscan | 159,066 | 99.86% | yes |
| strict-10 | cse_14-02 | FTP-BruteForce | 60,000 | 100.00% |  |
| strict-10 | cse_14-02 | SSH-Bruteforce | 60,000 | 49.94% |  |
| strict-10 | cse_15-02 | DoS attacks-GoldenEye | 41,508 | 0.70% |  |
| strict-10 | cse_15-02 | DoS attacks-Slowloris | 10,990 | 45.64% |  |
| strict-10 | cse_16-02 | DoS attacks-Hulk | 60,000 | 96.34% |  |
| strict-10 | cse_16-02 | DoS attacks-SlowHTTPTest | 60,000 | 0.00% |  |
| strict-10 | cse_21-02 | DDOS attack-HOIC | 60,000 | 0.00% |  |
| strict-10 | cse_21-02 | DDOS attack-LOIC-UDP | 1,730 | 99.60% |  |
| strict-10 | cse_23-02 | Brute Force -Web | 362 | 0.28% |  |
| strict-10 | cse_23-02 | Brute Force -XSS | 151 | 0.00% |  |
| strict-10 | cse_23-02 | SQL Injection | 53 | 15.09% |  |
| strict-10 | cse_02-03 | Bot | 60,000 | 0.22% |  |
| strict-10 | portmap | Portmap | 177,197 | 1.53% | yes |
| strict-10 | drdos_dns | DrDoS_DNS | 193,629 | 0.90% | yes |
| strict-10 | drdos_ldap | DrDoS_LDAP | 196,181 | 0.01% | yes |
| strict-10 | drdos_ntp | DrDoS_NTP | 199,282 | 9.05% | yes |
| strict-10 | drdos_ssdp | DrDoS_SSDP | 196,860 | 30.61% | yes |
| relaxed-38 | tuesday | FTP-Patator | 3,972 | 0.00% |  |
| relaxed-38 | tuesday | SSH-Patator | 2,961 | 0.00% |  |
| relaxed-38 | wednesday | DoS GoldenEye | 7,567 | 0.00% |  |
| relaxed-38 | wednesday | DoS Hulk | 158,468 | 0.00% |  |
| relaxed-38 | wednesday | DoS Slowhttptest | 1,740 | 0.00% |  |
| relaxed-38 | wednesday | DoS Slowloris | 3,859 | 0.00% |  |
| relaxed-38 | wednesday | Heartbleed | 11 | 100.00% | yes |
| relaxed-38 | thursday | Infiltration | 36 | 36.11% | yes |
| relaxed-38 | thursday | Infiltration - Portscan | 71,767 | 33.27% | yes |
| relaxed-38 | thursday | Web Attack - Brute Force | 73 | 94.52% |  |
| relaxed-38 | thursday | Web Attack - SQL Injection | 13 | 0.00% |  |
| relaxed-38 | thursday | Web Attack - XSS | 18 | 100.00% |  |
| relaxed-38 | friday | Botnet | 736 | 1.90% |  |
| relaxed-38 | friday | DDoS | 95,144 | 96.49% |  |
| relaxed-38 | friday | Portscan | 159,066 | 0.05% | yes |
| relaxed-38 | cse_14-02 | FTP-BruteForce | 60,000 | 100.00% |  |
| relaxed-38 | cse_14-02 | SSH-Bruteforce | 60,000 | 0.02% |  |
| relaxed-38 | cse_15-02 | DoS attacks-GoldenEye | 41,508 | 0.00% |  |
| relaxed-38 | cse_15-02 | DoS attacks-Slowloris | 10,990 | 20.31% |  |
| relaxed-38 | cse_16-02 | DoS attacks-Hulk | 60,000 | 0.00% |  |
| relaxed-38 | cse_16-02 | DoS attacks-SlowHTTPTest | 60,000 | 0.00% |  |
| relaxed-38 | cse_21-02 | DDOS attack-HOIC | 60,000 | 23.88% |  |
| relaxed-38 | cse_21-02 | DDOS attack-LOIC-UDP | 1,730 | 0.00% |  |
| relaxed-38 | cse_23-02 | Brute Force -Web | 362 | 73.48% |  |
| relaxed-38 | cse_23-02 | Brute Force -XSS | 151 | 50.99% |  |
| relaxed-38 | cse_23-02 | SQL Injection | 53 | 79.25% |  |
| relaxed-38 | cse_02-03 | Bot | 60,000 | 0.02% |  |
| relaxed-38 | portmap | Portmap | 177,197 | 0.00% | yes |
| relaxed-38 | drdos_dns | DrDoS_DNS | 193,629 | 0.00% | yes |
| relaxed-38 | drdos_ldap | DrDoS_LDAP | 196,181 | 0.00% | yes |
| relaxed-38 | drdos_ntp | DrDoS_NTP | 199,282 | 0.00% | yes |
| relaxed-38 | drdos_ssdp | DrDoS_SSDP | 196,860 | 0.00% | yes |
| all-72 (ablation) | tuesday | FTP-Patator | 3,972 | 3.93% |  |
| all-72 (ablation) | tuesday | SSH-Patator | 2,961 | 0.00% |  |
| all-72 (ablation) | wednesday | DoS GoldenEye | 7,567 | 81.10% |  |
| all-72 (ablation) | wednesday | DoS Hulk | 158,468 | 99.42% |  |
| all-72 (ablation) | wednesday | DoS Slowhttptest | 1,740 | 73.91% |  |
| all-72 (ablation) | wednesday | DoS Slowloris | 3,859 | 95.62% |  |
| all-72 (ablation) | wednesday | Heartbleed | 11 | 72.73% | yes |
| all-72 (ablation) | thursday | Infiltration | 36 | 91.67% | yes |
| all-72 (ablation) | thursday | Infiltration - Portscan | 71,767 | 98.54% | yes |
| all-72 (ablation) | thursday | Web Attack - Brute Force | 73 | 0.00% |  |
| all-72 (ablation) | thursday | Web Attack - SQL Injection | 13 | 76.92% |  |
| all-72 (ablation) | thursday | Web Attack - XSS | 18 | 0.00% |  |
| all-72 (ablation) | friday | Botnet | 736 | 0.14% |  |
| all-72 (ablation) | friday | DDoS | 95,144 | 100.00% |  |
| all-72 (ablation) | friday | Portscan | 159,066 | 99.94% | yes |
| all-72 (ablation) | cse_14-02 | FTP-BruteForce | 60,000 | 100.00% |  |
| all-72 (ablation) | cse_14-02 | SSH-Bruteforce | 60,000 | 48.57% |  |
| all-72 (ablation) | cse_15-02 | DoS attacks-GoldenEye | 41,508 | 30.29% |  |
| all-72 (ablation) | cse_15-02 | DoS attacks-Slowloris | 10,990 | 97.94% |  |
| all-72 (ablation) | cse_16-02 | DoS attacks-Hulk | 60,000 | 94.91% |  |
| all-72 (ablation) | cse_16-02 | DoS attacks-SlowHTTPTest | 60,000 | 100.00% |  |
| all-72 (ablation) | cse_21-02 | DDOS attack-HOIC | 60,000 | 100.00% |  |
| all-72 (ablation) | cse_21-02 | DDOS attack-LOIC-UDP | 1,730 | 34.28% |  |
| all-72 (ablation) | cse_23-02 | Brute Force -Web | 362 | 30.94% |  |
| all-72 (ablation) | cse_23-02 | Brute Force -XSS | 151 | 96.03% |  |
| all-72 (ablation) | cse_23-02 | SQL Injection | 53 | 58.49% |  |
| all-72 (ablation) | cse_02-03 | Bot | 60,000 | 70.71% |  |
| all-72 (ablation) | portmap | Portmap | 177,197 | 96.41% | yes |
| all-72 (ablation) | drdos_dns | DrDoS_DNS | 193,629 | 99.84% | yes |
| all-72 (ablation) | drdos_ldap | DrDoS_LDAP | 196,181 | 99.99% | yes |
| all-72 (ablation) | drdos_ntp | DrDoS_NTP | 199,282 | 98.63% | yes |
| all-72 (ablation) | drdos_ssdp | DrDoS_SSDP | 196,860 | 58.06% | yes |

## Reproducibility

- Code: option1_lib.py, option1_data.py, option1_select_features.py, option1_protocol.py, option1_train_eval.py, option1_report.py, download_ddos2019_option1.py; tests: tests/test_option1_lib.py.
- Code SHA-256 at freeze vs at run: strict-10/internal: identical; strict-10/external: identical; relaxed-38/internal: identical; relaxed-38/external: identical; all-72 (ablation)/internal: identical; all-72 (ablation)/external: identical
- Data (gitignored): corrected CICIDS2017; CSE-CIC-IDS2018 processed CSVs (6 days); CICDDoS2019 mirror baalajimaestro/CICDDoS2019 (SHA-256 matched to mirror LFS), see data/external_ddos2019_option1/download_manifest.json.
- v4 (runs/cicids_hybrid_v4, models/), v5 and Phase 4 artefacts were only read.
