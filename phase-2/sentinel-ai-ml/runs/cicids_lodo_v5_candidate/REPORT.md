# v5 candidate - leave-one-day-out study (research only)

Status: **RESEARCH CANDIDATE - not deployed, v4 untouched**. Generated 2026-12-06T17:01:18.506922+00:00.

v4 is scored read-only on the same rows with its frozen threshold. v4 was trained on the original CICIDS2017 extraction including these days, so its rows below measure extractor shift (corrected CICFlowMeter), not unseen-day generalisation. v4's documented figures (dev 99.26% / FPR 4.40%, Friday 0% / 2.14%, Portmap 0.0113%) are unchanged.

| Held-out day | Attack rows | Unseen families | v5 recall | v5 FPR | v5 F1 | v5 PR-AUC | v4 recall | v4 FPR | v4 F1 | v4 PR-AUC |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| monday (2017-07-03) | 0 | - | n/a | 3.84% | n/a | n/a | n/a | 31.75% | n/a | n/a |
| tuesday (2017-07-04) | 6,933 | FTP-Patator, SSH-Patator | 0.07% | 0.60% | 0.0011 | 0.0794 | 100.00% | 29.92% | 0.1282 | 0.5963 |
| wednesday (2017-07-05) | 171,645 | DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed | 49.88% | 1.91% | 0.6501 | 0.7878 | 100.00% | 29.28% | 0.7861 | 0.9792 |
| thursday (2017-07-06) | 71,907 | Infiltration, Infiltration - Portscan, Web Attack - Brute Force, Web Attack - SQL Injection, Web Attack - XSS | 51.69% | 13.12% | 0.5062 | 0.5399 | 99.55% | 29.19% | 0.6290 | 0.9006 |
| friday (2017-07-07) | 254,946 | Botnet, DDoS, Portscan | 29.64% | 16.89% | 0.3985 | 0.6520 | 100.00% | 28.29% | 0.8620 | 0.9796 |

## CICDDoS2019 Portmap (external; all-days candidate)

Rows kept: 181,894 (non-finite excluded: 9,800).

| Model | Recall | FPR | F1 | PR-AUC |
|---|---:|---:|---:|---:|
| v5 candidate | 15.61% | 34.47% | 0.2679 | 0.9800 |
| v4 (same rows) | 0.29% | 18.29% | 0.0058 | 0.9473 |

## Design

- **dropped_capture_specific:** ['Source Port', 'Destination Port', 'Fwd Header Length', 'Bwd Header Length', 'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'min_seg_size_forward']
- **normalisation:** per-day signed log1p + (x - median_day)/IQR_day on that day's unlabelled rows (transductive, label-free)
- **exclusions:** ["labels containing 'Attempted'", 'rows with non-finite feature values']
- **model:** HistGradientBoostingClassifier(max_iter=300, lr=0.1, max_leaf_nodes=63, l2=1.0, class_weight=balanced)
- **training_sample:** {'max_benign': 200000, 'max_per_attack_family': 30000}
- **threshold_rule:** highest-recall threshold with FPR <= 1% on a Flow-ID-grouped 20% validation split of the TRAINING days

## Reading these numbers honestly (added after the run)

- **Verdict: v5 is not a better detector than v4, and it is not deployed.**
  - v5 trades recall for FPR. On unseen days its FPR is lower than v4's on this extraction: 0.6-16.9% against about 28-32%.
  - Its recall on unseen attack families is low: 0.07% on Tuesday (Patator), 49.9% on Wednesday, 51.7% on Thursday and 29.6% on Friday.
  - On the training days' own validation split it reaches 99.98% recall at 1.0% FPR. The gap between that figure and the held-out days is the generalisation problem, measured.
- **The Portmap PR-AUC is not informative.** Portmap rows are 97.4% attack (177,197 of 181,894), so a random scorer already gets a PR-AUC of about 0.974. Use recall and FPR there: v5 reaches 15.61% recall at 34.47% FPR; v4 reaches 0.29% recall at 18.29% FPR on the same rows.
- **v4's Portmap recall here (0.29%) is not its documented 0.0113%,** because the row set differs: this run excludes 9,800 non-finite rows, and the original evaluation may have sampled or preprocessed rows differently. The documented figure is unchanged and remains the reference.
- **v4's 100% recall on these days** comes with about 29% FPR. It reflects the shift between the original and corrected CICFlowMeter extractions, which v4 was not trained on. It is not unseen-day skill.
