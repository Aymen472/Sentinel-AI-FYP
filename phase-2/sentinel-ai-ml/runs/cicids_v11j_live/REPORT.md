# v11j: exporter-robust retrain of v11 (20 Dec 2026)

**Status: shadow score only.** Frozen v4 remains the alert decision. v11j is shown next to it as a research second opinion.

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

## Limits

1. **PortScan is not an unseen family.** Thursday's "Infiltration - Portscan" rows are mapped to PortScan, so in the
   Mon-Thu bundle only DDoS and Botnet are unseen. The frozen `protocol.json` of both runs still carries the old wording;
   it is left as it was frozen, and `evaluation_monthu.json` records the correct family status.
2. **Friday is not a fully independent test.** The exporter differences were diagnosed on this same capture
   (`parity/v11_friday_diag.py`) before the adapter and column list were chosen.
3. **The FPR target is missed on exporter flows.** Thresholds come from CSV rows; on Java flows op1 gives 9-10%, not 1%.

The live Python Wi-Fi exporter was not part of this evaluation; 35 of its 79 features differ from the training data.
De-duplication ran before the 8 columns were zeroed, so rows that differ only in those columns may sit in both the
training and test part of the all-days CSV evaluation.

## Integrity

All 42 frozen production files were re-hashed after training and are unchanged. Model binaries stay local; their hashes
are in `bundle_*/SHA256SUMS.json`.
