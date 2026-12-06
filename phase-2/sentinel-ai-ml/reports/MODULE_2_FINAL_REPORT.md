# Sentinel AI Module 2: Final Results and Limitations

## Limited external DDoS check — 18 November 2026

The frozen targeted-development candidate was evaluated on the complete CICDDoS2019 `03-11/Portmap.csv` from a revision-pinned public mirror. The file was selected by size before predictions; the download matched mirror SHA256 metadata. Official-source byte identity and exact extractor build equivalence remain unverified. All 79 required features were present and a duration/rate consistency check passed. Model and threshold were unchanged.

On 181,894 valid rows: accuracy 2.5900%, attack recall 0.0113%, precision 76.9231%, FPR 0.1277%; 6 false-positive flows and 177,177 missed attacks. 9,800 invalid rows were rejected and counted. Overlap/duplicate sensitivity results are saved. This file is now consumed evaluation evidence. No 24-hour false-alert-budget claim, Bot/DoS Hulk certification, production promotion or CSE adaptation follows from this limited result.

See `reports/phase2_external_ddos2019_portmap.md` and `runs/external_ddos2019_portmap_v1/results.json`.


## Targeted development follow-up — 18 November 2026

Bot/DoS Hulk improvement was evaluated on existing training/validation only. Training expanded to 403,736 unique rows, preserving all 1,156 available Bot examples and increasing DoS Hulk to 100,000 and BENIGN to 200,000. Binary-balanced RF, equal-family XGBoost, softened-family XGBoost and a fixed blend grid were compared. Exact validation-negative cutoffs enforce the fixed-reference-load false-alarm budget, with score ties handled explicitly.

See `reports/phase2_targeted_development.md` for results. This is adaptive validation evidence: previously seen test failures motivated the work, but test scores were not recomputed or tuned. The operational v2 test report remains the latest completed held-out evaluation. A selected development candidate is not a newly test-validated or deployed model. Independent compatible labeled evaluation remains pending.


## Current evaluation — 18 November 2026

The CICIDS operational evaluation is complete: all-days known-family holdout plus five leave-one-day-out folds, frozen group-separated splits, validation-only thresholds, rare-family weighting, day-level false-positive counts, and validation TreeSHAP. Source verification covered all 2,827,876 rows. The final run is `runs/cicids_operational_v2`; v1 training/splits were reused, and its source-volume calibration was replaced before any test prediction with a fixed 500,000 benign flows/day reference load.

The known-family candidate achieved 98.32% accuracy, 91.39% overall attack recall and 0.00305% FPR (14 false-positive held-out flows). DDoS/PortScan/Bot recall was 98.61%/94.74%/76.35%. Full-day false-positive projections from the group holdout range from about 4.93 to 29.54, but are estimates, not 24-hour guarantees.

Unseen-family detection remains weak: held-out Friday recall was 2.14%; held-out Thursday had zero attack recall and 981 false-positive flows. Passing validation did not ensure held-out-day success. The known-family score is not independent external evidence and does not replace the historical Friday failure with a success claim. Heartbleed has no independent known-family test group; other rare classes have tiny supports.

See `reports/phase2_cicids_operational.md`, `reports/phase2_scope_and_transfer_gate.md`, and `reports/cicids_operational_figures/`. CSE adaptation is no longer being expanded. No experimental candidate was promoted to the live API. The next phase of model improvement must use development/validation evidence; these test folds are now consumed.


Report prepared: 14 November 2026

## Objective

Prepare CICIDS2017 and UNSW-NB15 data, compare classification models, measure detection quality, and save artifacts for later integration with compatible network-flow input.

## Data and audit

- CICIDS2017 cleaned source: 2,827,876 rows; original file retained.
- CICIDS development sample: 119,603 rows, capped at 20,000 per class.
- UNSW-NB15 official train and test CSVs were evaluated separately.
- Full CICIDS audit found 199 exact duplicate source rows, 16,918 repeated feature vectors, no conflicting labels for identical feature vectors, and no missing, invalid numeric, or infinite values in the audited cleaned file.
- CICIDS has severe rarity for Heartbleed (11), SQL Injection (21), and Infiltration (36) in the combined cleaned data.

## CICIDS binary detector: development split

The known-attack development run groups identical model-input feature rows so copies do not cross the train, validation, and test sets. It uses a balanced development sample drawn from the same collection; it does not hold out whole capture days or sessions.

Selected model: Random Forest binary BENIGN/ATTACK. Threshold 0.60 was selected on the validation portion.

| Measure | Test result |
|---|---:|
| Rows | 17,952 |
| Accuracy | 99.97% |
| Balanced accuracy | 99.95% |
| Macro F1 | 99.94% |
| Attack precision | 99.99% |
| Attack recall | 99.97% |
| False-positive rate | 0.067% |
| False alerts per 1,000 benign flows | 0.67 |
| False negatives | 4 |

These are development-set results and must not be presented as real-world or independent-day performance. The test includes only four SQL Injection and two Heartbleed examples; those class-specific results are not reliable.

## CICIDS unseen-day stress test

The earlier chronological run trained on 3–5 July, used 6 July for threshold selection, and tested 7 July after excluding matching feature rows and flow identifiers. The training dates did not include Friday's DDoS, PortScan, or Bot attacks. The validation date contained only 36 Infiltration attacks after overlap filtering, and the threshold selection missed all 36. The chosen threshold was 0.95.

| Measure | 7 July result |
|---|---:|
| Rows retained | 495,540 |
| Accuracy | 49.32% |
| Balanced accuracy | 49.99% |
| Macro F1 | 33.03% |
| Attack recall | 0% |
| Attacks missed | 251,108 |

This demonstrates that the model did not generalize to the attack types absent from training in this experiment. Keep this result as a limitation and do not tune against this test set.

## CICIDS multiclass development comparisons

| Model | Accuracy | Balanced accuracy | Macro F1 |
|---|---:|---:|---:|
| Random Forest, grouped common classes | 99.50% | 90.64% | 92.13% |
| XGBoost, grouped common classes | 99.61% | 89.24% | 89.12% |
| DNN, grouped common classes | 98.56% | 89.98% | 87.90% |

Random Forest had the best macro F1 in this development comparison. Heartbleed and SQL Injection were absent from at least one grouped split and excluded from the comparison. The remaining very rare classes still have too few examples for dependable conclusions.

## UNSW-NB15 multiclass comparison

| Model | Accuracy | Balanced accuracy | Macro F1 |
|---|---:|---:|---:|
| Random Forest | 74.91% | 51.43% | 48.84% |
| XGBoost | 76.95% | 54.34% | 50.75% |
| DNN | 65.31% | 60.73% | 41.18% |

XGBoost had the highest accuracy and macro F1. Multiclass performance, especially for rare categories, remains weak.

## UNSW-NB15 binary comparison

| Model | Accuracy | Balanced accuracy | Macro F1 |
|---|---:|---:|---:|
| Random Forest | 87.14% | 85.84% | 86.52% |
| XGBoost | 87.39% | 86.11% | 86.78% |
| DNN | 88.71% | 87.85% | 88.36% |

DNN was strongest by these measures. Attack recall was 96%; benign recall was 79%, so false alerts on normal traffic remain a concern.

## Selected artifacts

- CICIDS binary detector: `runs/cicids_known_attacks_v1/models/random_forest_binary.pkl`
- CICIDS feature list: `runs/cicids_known_attacks_v1/models/feature_columns.pkl`
- CICIDS binary threshold: 0.60, selected on that run's validation split.
- CICIDS known-attack report: `runs/cicids_known_attacks_v1/reports/known_attacks_results.json`
- CICIDS unseen-day report: `runs/cicids_day_holdout_v1/report.json`
- CICIDS binary feature importance: `reports/cicids_binary_feature_importance.csv`
- UNSW comparison reports: `reports/unsw_results.json` and `reports/unsw_binary_results.json`

## Important boundaries and next work

1. The balanced CICIDS known-attack score is an experiment on a development sample, not a representative estimate of live performance.
2. The Friday stress test failed to detect Friday's unseen attack categories. The current model should not be described as detecting unknown attacks.
3. The threshold must be revalidated with a larger validation period containing enough examples of each attack family.
4. The dataset-level feature importance is a global summary, not an explanation for each alert.
5. CICIDS/UNSW models expect network-flow fields. Winlogbeat Windows event records do not supply those fields and cannot be passed directly to these models.
6. The active training environment is pinned in requirements-lock.txt, and model_manifest.json records model artifacts, features, preprocessing, labels, thresholds, evaluation results, and limitations.

## Conclusion

Module 2 includes reproducible RF, XGBoost, DNN, and hybrid experiments for CICIDS2017, UNSW-NB15, and a clearly labeled synthetic insider simulation. CICIDS development and the synthetic simulation meet the numeric targets; XGBoost alone outperformed the CICIDS hybrid on that development split. UNSW v1 missed both targets on the official test. UNSW v3 meets both targets on a later signature-disjoint raw-part-4 holdout (99.98% accuracy; 0.00147% FPR; 88.33% attack recall), while the official-test v3 figure is exploratory because that test file informed earlier candidate development. The raw-part holdout is from the same UNSW release and has only 317 attacks, all labeled Generic, so it does not establish performance across attack families. A separate 78-feature CICIDS2017-to-CSE-CIC-IDS2018 transfer experiment detected 59.19% of attacks but had 32.56% FPR; both numeric targets failed. A CSE Feb 23 same-file signature-disjoint development trial later reached 95.08% sampled accuracy, 98.77% attack recall, and 4.95% FPR after adding CSE labels, but the source day was already examined and the projected alert precision at its original prevalence was only 1.07% at that high-recall point. This is not independent external validation. The CICIDS unseen-Friday stress test also remains a failure for the earlier Random Forest. Phase 2 core implementation is complete, but external/generalization validation is not; no unseen-attack detection claim is supported.
## Unseen-day stress test

The model was trained on July 3–5, validated on July 6, and tested on July 7. DDoS, PortScan, and Bot appeared only on July 7 in this dataset, so none of these attack types were present in training.

On the Friday test, the model detected 0 of 251,108 attack flows at the tested thresholds. At threshold 0.95, accuracy was 49.32%, attack recall was 0%, and there were 32 false alerts among 244,432 benign flows. This is an important limitation: the model did not generalize to these unseen attack types.

The earlier grouped development results are not a substitute for this unseen-day result. A stronger independent test for DDoS, PortScan, and Bot requires additional labeled captures of those attacks.

## Roadmap Completion Addendum — 16 November 2026

### RF, XGBoost, DNN, and hybrid comparison

The CICIDS2017 binary hybrid was trained and tuned using a validation split from the development sample. Exact feature vectors were kept in one partition. The held-out test contains 17,939 rows; weights were selected on validation only. The hybrid used weights RF 0.1, XGBoost 0.1, and DNN 0.8. It achieved 99.26% accuracy, 98.66% macro F1, 100.00% attack recall, and 4.40% FPR on this development split. The roadmap's 92% accuracy and under-5% FPR targets were met on this split. XGBoost alone scored higher on the same split (99.78% accuracy, 1.30% FPR), so the hybrid is not the best CICIDS model by these measures. Neither result replaces the separate unseen-day stress test; the current RF missed all Friday attacks in that test, and the new hybrid has not yet been evaluated on that chronological test.

### Synthetic insider dataset and model comparison

A deterministic synthetic dataset was generated with 40,000 events from 1,000 users and 14 behavior features. It includes normal sessions and four simulated behaviors: off-hours access, bulk exfiltration, credential anomalies, and privilege misuse. Users were assigned wholly to train, validation, or test partitions to prevent user leakage. On 6,000 held-out events, the weighted RF/XGBoost/DNN hybrid achieved 99.93% accuracy, 99.22% macro F1, 98.47% insider recall, and 0.034% FPR. RF/XGBoost/DNN and hybrid results are saved in `runs/synthetic_insider_hybrid_v2/reports/synthetic_insider_results.json`. These are results on a generated distribution only, not evidence of real-world insider detection.

### UNSW-NB15 v1 baseline result and roadmap target

RF, XGBoost, and DNN were trained from the official training CSV; the official testing CSV remained untouched until the validation-selected threshold and voting weights were frozen. On 82,332 official test rows, the hybrid achieved 89.79% accuracy and 19.38% FPR. It did **not** meet the 92% accuracy or under-5% FPR targets. Although its validation FPR was under 5%, the official-test FPR rose substantially, showing that the threshold did not transfer across the split. This target failure is retained in `runs/unsw_hybrid_v1/reports/unsw_hybrid_results.json`; it must not be hidden by the better CICIDS development or synthetic results.

### Phase 2 status

The roadmap's dataset preparation, RF/XGBoost/DNN comparisons, and hybrid-engine comparison have reproducible artifacts for CICIDS2017, UNSW-NB15, and synthetic insider behavior. CICIDS development, synthetic simulation, and the new signature-disjoint UNSW raw-part holdout meet the numeric accuracy/FPR targets. The synthetic result is simulated only; the UNSW raw-part holdout is from the same release and has a low attack prevalence, so its accuracy is prevalence-sensitive. The earlier official-test v3 result is exploratory because v1/v2 results on that file informed later development. A genuinely external capture remains the next validation step. Unseen-day CICIDS generalization remains a documented failure for the earlier Random Forest; no unseen-attack claim is supported.


### New signature-disjoint labeled UNSW holdout

A labeled raw UNSW-NB15 part-4 CSV was checksum-verified against the published [Zenodo file record](https://zenodo.org/records/10140548) (MD5 `f55875cab7f037fdad40b5b737e7db5e`). UNSW describes the four-part, 2,540,044-record source dataset and the official train/test partitions on its [dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset). It contains 440,044 rows. To avoid reusing earlier examples, rows matching prior training/testing examples on a 16-field model-input fingerprint were removed, then repeated fingerprints were deduplicated. This produced 203,864 rows: 203,547 Normal and 317 Attack. The v3 weights and threshold were frozen before this evaluation.

On this holdout, v3 achieved 99.9804% accuracy, 94.16% balanced accuracy, 88.33% attack recall, and 0.00147% FPR (3 false positives among 203,547 Normal rows). Both numerical roadmap targets were met. The very low attack prevalence (0.155%) makes overall accuracy look especially high; balanced accuracy, attack recall, and FPR are essential context. This is a row/signature-disjoint subset from the same UNSW-NB15 release, not a separate network capture. The holdout was not used to tune v3.

Reproducible results: `runs/unsw_hybrid_v3/reports/unsw_raw_part4_disjoint_holdout_metrics.json`; row filtering and checksum audit: `data/unsw_north_part4_disjoint_holdout_v3_audit.json`.

### UNSW calibration iterations and target status

The first UNSW hybrid (v1) achieved 89.79% accuracy and 19.38% FPR. A validation-only conservative calibration (v2) improved accuracy to 93.02%, with 5.12% FPR. A stricter 0.5% validation-FPR calibration (v3) achieved 92.67% accuracy and 2.02% FPR on the same official test file; v3 uses RF/XGBoost/DNN weights 0.6/0.3/0.1 and threshold 0.880606. The two numeric targets are met in this observed result. However, after v1 and v2 results were viewed, the same official test was used again for v3, so v3 is exploratory rather than independent confirmation. Use a fresh labeled capture or a new untouched benchmark split for a defensible final claim. The active UNSW inference wrapper and manifest now point to v3; v1/v2 artifacts remain for comparison.

### External cross-dataset evaluation and feature audit — 17 November 2026

The official processed [CSE-CIC-IDS2018 dataset](https://www.unb.ca/cic/datasets/ids-2018.html) CSV for Friday 23 February 2018 was used as an external benchmark day. The active CICIDS2017 hybrid expects 79 input features, but the 2018 processed file has no `Source Port` column. The audit therefore maps 78 shared features by name and excludes `Source Port`; it does not invent or fill that feature. To keep the test fair, a separate 78-feature RF/XGBoost/DNN model was trained on CICIDS2017 development data. Exact feature signatures were grouped across train, validation, and internal test; voting weights and threshold were selected only on CICIDS2017 validation, then frozen before the 2018 CSV was scored. The existing 79-feature production candidate was not changed.

The frozen 78-feature model used weights RF/XGBoost/DNN = 0.1/0.1/0.8 and threshold 0.258977. Its CICIDS2017 internal test achieved 99.75% accuracy, 99.27% balanced accuracy, 99.97% attack recall, and 1.42% FPR. On 1,048,575 CSE-CIC-IDS2018 rows (1,048,009 benign and 566 attacks), it achieved 67.44% accuracy, 63.31% balanced accuracy, 59.19% attack recall, and 32.56% FPR (TN 706,794; FP 341,215; FN 231; TP 335). Category recall was 65.19% for Brute Force-Web (236/362), 50.99% for Brute Force-XSS (77/151), and 41.51% for SQL Injection (22/53). Both the 92% accuracy and under-5% FPR targets failed on this external benchmark. No threshold or weights were tuned using these results.

This shows that the CICIDS2017 validation operating point does not transfer to the separate CSE-CIC-IDS2018 capture day. It is a benchmark transfer result, not a real enterprise network capture; both datasets use CICFlowMeter-derived flow features. The downloaded file, its SHA-256, exact feature mapping, frozen model, and metrics are recorded under `data/external_cse_cic_ids2018/` and `runs/cicids_to_cse_cic2018_v3/`. The mapping audit is `runs/cicids_to_cse_cic2018_v3/reports/feature_mapping_audit.json`.

A feature-distribution diagnostic compared the CICIDS2017 training partition with the 2018 file using 10 quantile bins per feature. The largest PSI values were for `min_seg_size_forward` (5.88), `Max Packet Length` (5.16), `Packet Length Std` (3.86), and `Bwd Packet Length Max` (3.81); these fields had no missing/nonfinite values in either partition. This supports substantial feature-distribution shift as a likely contributor to the transfer failure, but PSI is descriptive and does not establish which fields caused the false positives. The diagnostic is `runs/cicids_to_cse_cic2018_v3/reports/feature_shift_diagnostic.json`.

### Missed-attack diagnosis

The earlier chronological CICIDS2017 stress test trained on 3–5 July, validated on 6 July, and tested on 7 July. Friday's 251,108 attacks were DDoS (90,747), PortScan (158,405), and Bot (1,956), none represented in the training labels. The validation day contained only 36 Infiltration attacks; the chosen threshold missed all 36. At the frozen threshold of 0.95, Friday attack recall was 0%, while 32 benign flows were false alarms. This is a training-coverage/generalization failure, not evidence that further tuning on Friday would be valid. The stress test belongs to the earlier Random Forest run, not the later v4 hybrid.

The UNSW signature-disjoint holdout had 37 missed attacks from 317, but all 317 attack rows carry the broad `Generic` category. It cannot diagnose recall across specific attack families. The cross-dataset 2018 result adds a separate failure signal: the 2017-selected operating point generated 341,215 false positives on 1,048,009 benign rows. Full error summary: `reports/phase2_error_diagnostics.json`.

### Current Phase 2 completion boundary

The implementation artifacts and same-benchmark numeric results exist. External validation has been attempted on a separate benchmark and failed both targets, and the earlier unseen-Friday experiment failed to detect attacks absent from training. A follow-up CSE development-only experiment showed that labeled target-domain data can improve same-day signature-held-out recall, but its false-alert projection was operationally poor and it is not a new independent test. Therefore Phase 2 implementation is complete, but broad performance/generalization targets are not fully demonstrated. Next, obtain representative labeled data from a different day or network, tune only on a separate validation period, define a false-alert-per-day/precision target, and evaluate once on a new untouched external capture. See `reports/phase2_domain_adaptation_trial.md` for the trial details.




## Cross-day follow-up — 17 November 2026

The new CICIDS2017 + CSE February 23 candidate was calibrated on CSE February 15 and evaluated on March 1 after freezing its configuration. Corrected results on 331,100 rows are 70.37% accuracy, 35.79% attack recall and 16.11% FPR. A predeclared strict operating point lowers FPR to 0.212% but recall falls to 0.216%. Both fail the joint targets. Twenty-five repeated CSV headers were excluded without retraining or changing thresholds. The training source has only 36 Infiltration examples, while the test has 93,063 Infilteration attacks. March 1 is now consumed as evaluation evidence; future development needs another untouched test. See `reports/phase2_cross_day_trial.md`.


## Infiltration expansion follow-up — 17 November 2026

The v2b candidate adds 13,558 CSE Infiltration training examples, with 16,600 CSE Infiltration validation examples in separate development time blocks. Validation selected 20% RF + 80% XGBoost. On the newly reserved February 28 file it achieved 82.66% accuracy, 6.57% attack recall and 7.71% FPR; both targets failed. Individual models also failed the joint targets. Exact-feature label ambiguity was measured and recorded, but it does not prove label errors or make 92% accuracy mathematically impossible. February 28 is now consumed evaluation data. The next work is feature/label provenance and representative capture validation. See `reports/phase2_infiltration_expansion.md`.
