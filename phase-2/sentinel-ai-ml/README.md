# Sentinel AI Module 2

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


Phase 2 core implementation is complete; validation hardening is still in progress. The CICIDS2017-to-CSE-CIC-IDS2018 transfer evaluation failed, while a later same-day CSE development trial met the coarse accuracy/FPR targets only on a signature-disjoint split of the already-reviewed day. It projected thousands of false alerts at that day’s original class prevalence and is not independent external validation or a deployable model. See `reports/MODULE_2_FINAL_REPORT.md`, `reports/phase2_error_diagnostics.json`, `reports/phase2_domain_adaptation_trial.md`, and `model_manifest.json` for evidence and limitations.

## Reproducible hybrid experiments

- CICIDS2017: `train_hybrid_cicids.py`, inference via `hybrid_engine.py`, artifacts in `runs/cicids_hybrid_v4/`.
- Cross-dataset check: `evaluate_cse_cic_2018_external.py` trains a separate 78-feature model on CICIDS2017 and evaluates the frozen model on the CSE-CIC-IDS2018 Friday 2018-02-23 file. It achieved 59.19% attack recall but 32.56% FPR; both roadmap operating targets were not met. A feature-shift diagnostic is saved beside the result. The active 79-feature model remains unchanged. Details are in `runs/cicids_to_cse_cic2018_v3/reports/`.
- CSE domain-adaptation development trial: `train_cse_feb23_in_domain_trial.py` fits a separate 78-feature RF/XGBoost/DNN candidate after adding labels from the Feb 23 CSE file. Its signature-disjoint same-file holdout reached 95.08% sampled accuracy, 98.77% attack recall, and 4.95% FPR at the high-recall operating point. At the source day's 0.054% attack prevalence, that FPR projects roughly 51,900 false alerts; the lower-alert threshold sweep is also documented. This data was already examined and is development-only; the candidate is not deployed and does not establish external generalization. See `reports/phase2_domain_adaptation_trial.md` and `runs/cse_feb23_in_domain_trial_v2/`.
- UNSW-NB15: `train_unsw_hybrid.py`, inference via `unsw_hybrid_engine.py`, artifacts in `runs/unsw_hybrid_v3/`. V3 meets both numeric targets on a new 16-feature-signature-disjoint holdout from raw UNSW-NB15 part 4: 99.98% accuracy, 94.16% balanced accuracy, 88.33% attack recall, and 0.00147% FPR. This is from the same UNSW release and is attack-imbalanced (317 attacks in 203,864 rows), so external capture validation is still needed. The earlier official-test v3 result is exploratory because v1/v2 results on that file informed later development.
- Synthetic insider behavior: `generate_synthetic_insider.py` creates a deterministic 40,000-event simulation; `train_synthetic_insider.py` trains RF/XGBoost/DNN and the weighted hybrid; inference via `synthetic_insider_engine.py`; artifacts in `runs/synthetic_insider_hybrid_v2/`. Results apply only to this synthetic simulation.

All three hybrid runs use validation-selected thresholds and weights and retain held-out evaluation results. Check `requirements-lock.txt` for the pinned environment and `model_manifest.json` for model features, labels, preprocessing, artifacts, metrics, and caveats.

Network-flow models require network-flow features for live inference. Winlogbeat Windows events alone do not provide these features. The CICIDS unseen-Friday stress test is a documented failure; no unknown-attack detection claim is supported. The CSE same-day trial does not replace a new untouched day or a labeled capture from the intended deployment network.


## Cross-day follow-up — 17 November 2026

The new CICIDS2017 + CSE February 23 candidate was calibrated on CSE February 15 and evaluated on March 1 after freezing its configuration. Corrected results on 331,100 rows are 70.37% accuracy, 35.79% attack recall and 16.11% FPR. A predeclared strict operating point lowers FPR to 0.212% but recall falls to 0.216%. Both fail the joint targets. Twenty-five repeated CSV headers were excluded without retraining or changing thresholds. The training source has only 36 Infiltration examples, while the test has 93,063 Infilteration attacks. March 1 is now consumed as evaluation evidence; future development needs another untouched test. See `reports/phase2_cross_day_trial.md`.


## Infiltration expansion follow-up — 17 November 2026

The v2b candidate adds 13,558 CSE Infiltration training examples, with 16,600 CSE Infiltration validation examples in separate development time blocks. Validation selected 20% RF + 80% XGBoost. On the newly reserved February 28 file it achieved 82.66% accuracy, 6.57% attack recall and 7.71% FPR; both targets failed. Individual models also failed the joint targets. Exact-feature label ambiguity was measured and recorded, but it does not prove label errors or make 92% accuracy mathematically impossible. February 28 is now consumed evaluation data. The next work is feature/label provenance and representative capture validation. See `reports/phase2_infiltration_expansion.md`.
