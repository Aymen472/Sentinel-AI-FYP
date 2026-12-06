# Infiltration training expansion: completed, targets not met

## What changed

Training now includes previously evaluated March 1 CSE-CIC-IDS2018 data, alongside CICIDS2017, CSE February 15 and February 23. The new February 28 file was reserved for final evaluation until models and thresholds were saved. This is retrospective transfer between days in one benchmark: training includes a date after the test date, so it is not forward temporal or enterprise validation.

The initial block split was aborted because it had no validation Infiltration examples. Before final fitting, development-only labels were used to choose whole 30-minute blocks with stronger family coverage. No model or final-test performance was used for this split revision. Some rare families still have inadequate support.

The final split has 374,035 fitted training rows, including 13,558 CSE Infilteration examples plus 25 CICIDS2017 Infiltration examples. Validation has 462,447 rows, including 16,600 CSE Infilteration examples. Training removed 3,157 rows in conflicting-label signatures and 34,290 repeated feature signatures; validation excluded 58,804 rows matching fitted training.

RF, XGBoost, DNN (signed log1p + training-fitted scaling), and voting combinations were compared. Validation macro F1 under FPR <5% selected 20% RF +80% XGBoost, with DNN weight zero. Primary threshold: 0.40040912556648256. All alternatives used their own validation-selected thresholds.

## Measured results

| Evaluation | Accuracy | Attack recall | FPR | Attack precision |
|---|---:|---:|---:|---:|
| Selected candidate: validation | 96.74% | 61.37% | 0.24% | 95.67% |
| Selected candidate: final file | 82.66% | 6.57% | 7.71% | 9.73% |
| Strict threshold: final file | 83.76% | 4.99% | 6.27% | 9.15% |
| Selected candidate: prior-signature overlap excluded | 81.37% | 7.54% | 9.16% | 9.56% |
| DNN: final file | 84.67% | 2.96% | 4.99% | 6.98% |
| XGB: final file | 82.40% | 6.83% | 8.04% | 9.71% |
| RF: final file | 85.43% | 3.85% | 4.24% | 10.30% |

The final file has 544,200 benign and 68,871 Infilteration rows after removing 33 repeated CSV headers. The selected candidate detects 4,523 attacks, misses 64,348, and produces 41,968 false-positive rows. Classifying every row as benign would have 88.77% accuracy and zero attack recall; the selected candidate has only 82.66% accuracy and 49.43% balanced accuracy. The joint roadmap targets fail.

96,626 final rows match feature signatures present in fitted training or validation; excluding them still yields poor results. None of the individual models meets both numeric targets. Their test results did not change the preselected candidate.

## Post-evaluation feature/label audit

On February 28, 9,390 processed feature signatures contain both benign and attack labels, covering 51,995 rows (36,496 benign and 15,499 attack). Current features cannot distinguish opposite labels for the same inputs. A diagnostic count implies at least 14,884 errors for a deterministic classifier on these processed inputs, giving an optimistic file-specific accuracy ceiling of 97.57%. This does not rule out the 92% target and does not explain all of the current model error. Two 64-bit fingerprints (normal and reversed feature order) were used to reduce collision risk.

Across March 1 and February 28, 4,726 final attack rows match signatures labeled only benign on March 1; 2,834 final benign rows match signatures labeled only attack on March 1. These ambiguities can arise because flow features omit host/session context; conflicting feature-level labels alone do not prove annotation errors.

## Next decision

Extra Infiltration examples alone did not solve transfer. Continue with feature/schema/label-provenance auditing and representative capture design, rather than another test-directed threshold change. Inspect source capture/session context for contradictory feature patterns, verify production extractor semantics, and prepare a separately labeled validation/final capture if claiming operational performance. Neither February 28 nor March 1 remains untouched after these experiments. Preserve both failures; candidate is not approved for deployment.

## Artifacts

- Training: `train_infiltration_v2.py` (writes `runs/infiltration_v2b`)
- Protocol: `reports/infiltration_v2_protocol.json`
- Final results: `runs/infiltration_v2b/results.json`
- Split audit: `runs/infiltration_v2b/development_audit.json`
- Frozen selection: `runs/infiltration_v2b/frozen_config.json`
- Ambiguity audit: `runs/infiltration_v2b/feature_label_ambiguity.json`
- Source manifest: `data/cse_infiltration_v2/download_manifest.json`
- Official attack schedule: https://www.unb.ca/cic/datasets/ids-2018.html
