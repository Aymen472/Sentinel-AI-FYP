# v11j: exporter-robust retrain of v11 (20 Dec 2026)

**Status: shadow score only** (live threshold: Java-calibrated `java5`, see below). Frozen v4 remains the alert decision. v11j is shown next to it as a research second opinion.

## Recipe

Same as v11 (mean of two RF + XGBoost + DNN hybrids with connection context, split salt `cicids-v9`), with two changes
for the official Java CICFlowMeter (commit 98a5eba), which the lab scorer uses:

- **8 columns set to 0** in training, validation, test and scoring, because the exporter cannot reproduce them:
  Fwd/Bwd PSH Flags and the six Fwd/Bwd Avg Bytes/Bulk, Packets/Bulk and Bulk Rate columns.
- **3 columns recomputed** from flow totals at scoring time: Subflow Fwd Bytes, Subflow Bwd Bytes, Down/Up Ratio.

| Bundle | Training data | Use |
|---|---|---|
| `bundle_all` | all five days, all families | loaded by the live shadow path |
| `bundle_monthu` | Monday-Thursday | unseen-day check on Friday |

Thresholds target 1% (op1) and 5% (op5) FPR on benign **CSV** validation rows. Square brackets are Wilson 95% intervals.

## Result on the real Friday pcap

`Friday-WorkingHours.pcap` through Java CICFlowMeter: 544,088 labelled flows (222,546 benign, 161,741 DDoS, 159,065
PortScan, 736 Botnet). Source: `phase-3/sentinel-ai-inference/parity/v11_friday_java_eval_v2.json`.

| Model | Setting | FPR | Pooled recall | Botnet recall |
|---|---|---|---|---|
| v4 raw | frozen | 31.66% [31.47, 31.86] | 99.995% | 100% (736/736) |
| v4 + subflow adapter | frozen | 21.76% [21.59, 21.93] | 99.994% | 100% (736/736) |
| v11 all days (Friday in training) | op1 | 19.54% [19.38, 19.71] | 100% | 100% (736/736) |
| v11 all days (Friday in training) | op5 | 48.35% [48.14, 48.56] | 100% | 100% (736/736) |
| v11 Mon-Thu | op1 | 22.67% [22.49, 22.84] | 99.879% | 47.28% (348/736) |
| v11 Mon-Thu | op5 | 54.88% [54.67, 55.08] | 99.998% | 98.91% (728/736) |
| v11j all days (Friday in training) | op1 | 10.39% [10.26, 10.52] | 100% | 100% (736/736) |
| v11j all days (Friday in training) | op5 | 35.26% [35.06, 35.46] | 100% | 100% (736/736) |
| **v11j Mon-Thu** | **op1** | **9.09%** [8.97, 9.21] | 99.959% | 82.20% (605/736) |
| v11j Mon-Thu | op5 | 29.25% [29.06, 29.44] | 99.998% | 99.32% (731/736) |

DDoS and PortScan recall is 100% in every v11 and v11j row. For v4, DDoS is 99.991% (raw) and 99.989% (adapter), and
PortScan is 99.999%.

## Result on the corrected CICIDS2017 CSV

150,000 benign test rows in each case.

| Bundle | Setting | FPR | Pooled recall | Families below 100% |
|---|---|---|---|---|
| all days, held-out rows, all families seen | op1 | 0.964% [0.916, 1.015] | 99.999% | Infiltration 9/10 |
| all days, held-out rows, all families seen | op5 | 4.842% [4.735, 4.952] | 100% | none |
| Mon-Thu, whole Friday unseen | op1 | 1.634% [1.571, 1.699] | 99.824% | Botnet 71.20% (524/736) |
| Mon-Thu, whole Friday unseen | op5 | 5.467% [5.353, 5.584] | 99.996% | Botnet 99.32% (731/736) |

Small families in the all-days test: Infiltration n=10, WebAttack n=21, Botnet n=142.

## Threshold calibrated on Java CICFlowMeter flows (21 Dec 2026)

**Status: live shadow uses `bundle_all` at `java5`** (`bundle_*/java_calibration.json`, read by `v11_shadow.choose_threshold`).
v4 is still the alert decision.

Method: the CICIDS2017 Monday pcap (benign only, 10,822,507,416 B, SHA-256 `f6eac599...cca11972` from the Hugging Face
mirror `bencorn/CICIDS2017`) was converted with the same Java CICFlowMeter (453,589 flows; 452,922 used). A seeded half
(hash of Flow ID, salt 20261220; 228,253 flows) sets the threshold as a benign quantile; the other half (224,669 flows)
checks it. The threshold is then applied unchanged to Friday. Friday was never used to choose it. Script
`phase-3/sentinel-ai-inference/parity/v11_calibrate_java.py`, output `parity/v11_calibrate_java.json`, pipeline
`parity/monday_pipeline.py`.

| Bundle / setting | Threshold | Monday check FPR [95%] | Friday FPR [95%] | DDoS (n=161,741) | PortScan (n=159,065) | Botnet (n=736) |
|---|---|---|---|---|---|---|
| Mon-Thu, CSV op1 | 0.0088 | - | 9.09% [8.97, 9.21] | 100% | 100% | 82.20% (605) |
| Mon-Thu java1 | 0.822 | 1.04% [0.99, 1.08] | 0.000% | 4.60% | 99.63% | 0 |
| Mon-Thu java2 | 0.739 | 1.99% [1.93, 2.05] | 0.000% | 18.67% | 99.70% | 0 |
| **Mon-Thu java5** | 0.364 | 4.90% [4.81, 4.99] | **0.435% [0.408, 0.463]** | 89.90% [89.76, 90.05] | 99.93% | **0/736 [0, 0.52]** |
| All-days, CSV op1 | 0.0074 | - | 10.39% [10.26, 10.52] | 100% | 100% | 100% |
| All-days java1 | 0.865 | 1.04% [1.00, 1.09] | 0.000% | 43.46% | 99.90% | 13.45% (99) |
| All-days java2 | 0.811 | 1.97% [1.92, 2.03] | 0.002% | 46.64% | 99.92% | 85.05% (626) |
| **All-days java5 (live)** | 0.331 | 4.93% [4.84, 5.02] | **0.719% [0.685, 0.755]** | 94.88% [94.77, 94.98] | 100.00% (5 missed) | 99.86% (735) |

How to read it:

- **The honest FPR on exporter flows is the Monday check column (about 4.9% at java5), not the Friday column.** Friday
  benign traffic happens to score lower than Monday benign traffic, so Friday FPR (0.4-0.7%) is lower than the rate the
  threshold was built for. Quote java5 as "about 5% FPR on held-out Monday Java flows, 0.4-0.7% on Friday".
- **Unseen Botnet is lost.** In the Mon-Thu bundle (Friday unseen) Botnet recall drops from 82.2% to 0/736. The all-days
  numbers are optimistic because Friday CSV rows were in its training data; they show the threshold, not generalisation.
- Unseen DDoS keeps 89.9% recall in the Mon-Thu bundle at java5.
- The 1% and 2% settings cut too much recall to be useful.
- **Cross-network check failed.** Thresholds set on 583 labelled CSE-CIC-IDS2018 benign flows (282 to set, 301 to check)
  sit at 0.86-0.94 and give 0-44% DDoS recall on Friday: a threshold set on one network does not carry to another.
  The 2018 sample is small.
- An earlier interim run on the first 24 minutes of Monday (11,219 flows) gave a much lower java5 threshold
  (Friday FPR 3.8-4.1%); the full-day result above replaces it.

## Limits

1. **PortScan is not an unseen family.** Thursday's "Infiltration - Portscan" rows are mapped to PortScan, so in the
   Mon-Thu bundle only DDoS and Botnet are unseen. The frozen `protocol.json` of both runs still carries the old wording;
   it is left as it was frozen, and `evaluation_monthu.json` records the correct family status.
2. **Friday is not a fully independent test.** The exporter differences were diagnosed on this same capture
   (`parity/v11_friday_diag.py`) before the adapter and column list were chosen.
3. **CSV thresholds miss the FPR target on exporter flows** (op1 gives 9-10% on Java flows). The Java calibration below
   fixes the threshold, not the model; see its own limits.

The live Python Wi-Fi exporter was not part of this evaluation; 35 of its 79 features differ from the training data.
De-duplication ran before the 8 columns were zeroed, so rows that differ only in those columns may sit in both the
training and test part of the all-days CSV evaluation.

## Integrity

All 42 frozen production files were re-hashed after training and are unchanged. Model binaries stay local; their hashes
are in `bundle_*/SHA256SUMS.json`.
