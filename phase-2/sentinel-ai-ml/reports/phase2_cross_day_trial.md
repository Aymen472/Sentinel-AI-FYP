# Phase 2 cross-day experiment: completed, targets not met

The candidate was trained on CICIDS2017 development data plus CSE-CIC-IDS2018 February 23 training data. February 15 was used for DNN early stopping and threshold/weight selection. March 1 was evaluated only after the model configuration was saved. This is a held-out day within a public benchmark, not live enterprise validation.

## Results

| Operating point | Accuracy | Attack recall | FPR | Precision | False positives | Missed attacks |
|---|---:|---:|---:|---:|---:|---:|
| Validation-selected 5% FPR cap | 70.37% | 35.79% | 16.109% | 46.48% | 38,346 | 59,757 |
| Validation-selected 0.1% FPR cap | 71.80% | 0.22% | 0.212% | 28.47% | 505 | 92,862 |
| Primary, excluding prior matching signatures | 70.41% | 35.82% | 16.046% | 46.64% | 38,085 | 59,655 |

The cleaned final file contains 331,100 rows: 238,037 benign and 93,063 attacks labeled Infilteration (source spelling). The primary setting detects 33,306 attacks. Neither operating point meets both the 92% accuracy and below-5% FPR targets; the strict setting misses almost all attacks.

## Integrity and limitations

- 25 repeated CSV header rows were removed. The corrected evaluation reloads the saved models and identical thresholds; it performs no fitting or threshold selection. Validation contained no repeated headers.
- 91,638 validation rows matching training feature signatures were excluded before calibration. Final-test overlap audit found 803 rows matching training or validation. Metrics excluding these 803 rows show the same failure.
- Training contains 224,506 retained rows. Its CICIDS2017 source has only 36 Infiltration examples before filtering; February 23 adds web attacks. The final day contains 93,063 Infilteration attacks. This is a major coverage gap and a plausible contributor, not a proven causal explanation.
- Primary weights are RF/XGBoost/DNN = 0.1/0.8/0.1; thresholds are 0.015351432270108491 (primary) and 0.8765133662372829 (strict). Both were chosen before final scoring.
- March 1 has now been evaluated and cannot be presented as an untouched test for subsequent changes informed by this result.
- Candidate is not promoted to the active inference pipeline.

## Next work

Obtain additional labeled Infiltration traffic and representative benign traffic for training, diversify validation across attack families and capture periods, then reserve another untouched capture for final evaluation. Record per-family recall, precision, confusion counts and the false-alert budget. Do not choose a new threshold using the March 1 results.

## Artifacts

- Corrected results: `runs/cicids_domain_adapt_v1/reports/domain_adaptation_results_corrected.json`
- Model configuration: `runs/cicids_domain_adapt_v1/models/domain_adapt_config.json`
- Protocol: `reports/domain_adapt_v1_protocol.json`
- Source fingerprints: `data/cse_cic_2018_domain_v1/download_manifest.json`
- Training: `train_cicids_domain_adapt_v1.py`
- Frozen-model correction evaluator: `evaluate_domain_adapt_v1_clean.py`
