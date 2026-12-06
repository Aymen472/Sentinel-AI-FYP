# Targeted Bot / DoS Hulk development

Validation-only adaptive development, not independent confirmation. Previous operational tests remain unchanged; no new test scoring or production promotion. All candidates use the same group-separated training and validation partitions.

| Candidate | Overall recall | Bot recall | Hulk recall | Macro family recall | Worst FP / reference day |
|---|---:|---:|---:|---:|---:|
| old_rf_exact_cutoff | 97.77% | 57.61% | 97.01% | 75.81% | 30.30 |
| old_xgb_exact_cutoff | 93.51% | 79.44% | 88.30% | 83.09% | 48.49 |
| expanded_rf_binary | 98.75% | 54.31% | 98.95% | 77.06% | 34.28 |
| expanded_xgb_equal_family | 96.82% | 86.04% | 93.87% | 89.76% | 48.49 |
| expanded_xgb_sqrt_family | 99.50% | 88.07% | 99.25% | 90.77% | 49.15 |
| expanded_xgb_equal_family_rf_0.25 | 99.50% | 84.01% | 99.28% | 84.89% | 48.49 |
| expanded_xgb_equal_family_rf_0.5 | 99.57% | 80.20% | 99.53% | 84.32% | 48.49 |
| expanded_xgb_equal_family_rf_0.75 | 99.58% | 78.93% | 99.60% | 84.03% | 48.49 |
| expanded_xgb_sqrt_family_rf_0.25 | 99.59% | 79.19% | 99.55% | 84.40% | 48.49 |
| expanded_xgb_sqrt_family_rf_0.5 | 99.53% | 74.87% | 99.56% | 83.65% | 48.49 |
| expanded_xgb_sqrt_family_rf_0.75 | 99.53% | 75.38% | 99.58% | 83.68% | 48.49 |

Selected development candidate: **expanded_xgb_sqrt_family**.

The reference load is 500,000 benign flows/day. False-alarm estimates are validation point estimates, not 24-hour deployment guarantees. Exact validation cutoffs avoid a coarse 0.005 grid skipping useful operating points; this does not guarantee a future-day budget.

Bot validation support is 394 unique feature vectors. Infiltration has only one validation row, SQL injection three, Heartbleed none. Macro recall is sensitive to these tiny supports. No SMOTE or synthetic test rows were used.

Next gate: independently collected labeled traffic with compatible verified feature semantics. Previous test failures informed the choice of development priorities, so this candidate cannot be presented as an independent validation result on those same test folds. Known-family improvements do not establish unseen-family generalization.

## Per-family validation comparison

| Family | Validation flow support | Original recall | Selected recall |
|---|---:|---:|---:|
| DDoS | 25775 | 98.60% | 99.83% |
| PortScan | 31761 | 95.00% | 99.74% |
| Bot | 394 | 74.62% | 88.07% |
| Infiltration | 1 | 0.00% | 0.00% |
| Web Attack - Brute Force | 323 | 95.67% | 99.69% |
| Web Attack - XSS | 140 | 95.00% | 95.00% |
| Web Attack - Sql Injection | 3 | 33.33% | 100.00% |
| FTP-Patator | 1584 | 99.49% | 99.81% |
| SSH-Patator | 1180 | 98.64% | 99.83% |
| DoS slowloris | 1124 | 99.02% | 99.64% |
| DoS Slowhttptest | 1095 | 99.36% | 99.45% |
| DoS Hulk | 46137 | 84.07% | 99.25% |
| DoS GoldenEye | 2001 | 96.25% | 99.65% |
| Heartbleed | 0 | N/A | N/A |

The selected recipe and exact cutoff are saved in `candidate_config.json`. Group separation, frozen index hashes and the selected validation metrics were verified. No previous test predictions were recomputed.
