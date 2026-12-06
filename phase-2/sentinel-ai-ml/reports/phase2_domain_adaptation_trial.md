# Phase 2: CSE-CIC-IDS2018 domain-adaptation development trial

**Run:** `cse_feb23_in_domain_trial_v2`  
**Status:** completed exploratory experiment; candidate is not deployed  
**Active CICIDS 79-feature model:** unchanged

## Why the earlier target failed

The earlier transfer experiment trained on CICIDS2017 and then evaluated on CSE-CIC-IDS2018. On the Feb 23 web-attack day it reached 59.19% attack recall, 32.56% false-positive rate, and 67.44% accuracy. The feature-shift analysis found large differences between those datasets. That result shows the CICIDS-only threshold and learned feature patterns did not transfer reliably to the 2018 source.

## Experiment

This trial used the available labeled CSE Feb 23 file as development data. It sampled up to 60,000 benign rows and included all 566 labeled attack rows. The 78 features shared by the two processed datasets were used; `Source Port` was excluded because the CSE file does not contain it. Ambiguous-label signatures and duplicate exact feature signatures were removed before a stratified 70/15/15 train, validation, and holdout split. Therefore identical feature signatures could not leak between partitions.

The RF/XGBoost/DNN weights and threshold were selected on validation only. The active CICIDS model and its endpoint artifacts were not changed.

## Results

At the validation-selected high-recall operating point (validation FPR cap 5%):

| Holdout measure | Result |
|---|---:|
| Accuracy on sampled holdout | 95.08% |
| Balanced accuracy | 96.91% |
| Attack recall | 98.77% (80/81) |
| False-positive rate | 4.95% (427/8,622 benign) |
| Precision on sampled holdout | 15.78% |

Sampling limitation: the implementation took benign rows from the beginning of the file until the 60,000-row cap was reached. It did not draw a representative random sample across the whole day. Therefore all source-day false-alarm and precision projections below are illustrative extrapolations, not validated daily estimates. The new cross-day experiment samples benign rows throughout the training file.

The sample intentionally contains far more attacks than the source day: 81 attacks in 8,703 holdout rows, compared with 566 attacks in 1,048,575 total source rows. Applying the holdout rates to the original day's class counts projects about **51,900 false alarms** for roughly **559 detected attacks**, or about **1.1% alert precision**. This projection is approximate, but it makes clear that “FPR below 5%” alone is too weak as an operational success criterion for such a rare event.

### Threshold trade-off

FPR caps below are set on the validation partition. Holdout results and source-day alarm counts are estimates based on the disjoint-signature holdout rates.

| Validation FPR cap | Holdout attack recall | Holdout FPR | Estimated false alarms in source day | Estimated alert precision |
|---:|---:|---:|---:|---:|
| 5.0% | 98.77% | 4.95% | 51,902 | 1.07% |
| 2.0% | 92.59% | 2.46% | 25,769 | 1.99% |
| 1.0% | 91.36% | 1.31% | 13,735 | 3.63% |
| 0.5% | 88.89% | 0.64% | 6,685 | 7.00% |
| 0.1% | 86.42% | 0.19% | 1,945 | 20.10% |
| 0.05% | 80.25% | 0.09% | 972 | 31.84% |
| 0.01% | 80.25% | 0.03% | 365 | 55.47% |

The very-low-FPR points have limited calibration resolution: the validation set contains only 8,622 benign rows, and 81 attack examples in the holdout are too few to establish stable production recall. They are candidates for further validation, not final threshold recommendations.

## Interpretation and next work

Adding labeled target-domain examples sharply improved results on this Feb 23 signature holdout. This supports domain shift as a major contributor to the earlier failure. It does **not** prove the model generalizes to a new CSE day, another network, or live traffic: this same public day had already been examined, the holdout is from the same day/file, and the attack sample is small.

Next, collect or obtain representative labeled traffic from a different day/network, reserve it untouched, tune a threshold on a separate validation period, and set an operational false-alert budget (for example, false alerts per day and minimum precision) alongside accuracy and recall. Evaluate by attack family and report uncertainty intervals. Do not promote this candidate or describe this same-day result as independent external validation.

## Reproducibility

- Script: `train_cse_feb23_in_domain_trial.py`
- Results: `runs/cse_feb23_in_domain_trial_v2/results.json`
- Frozen validation config: `runs/cse_feb23_in_domain_trial_v2/frozen_config.json`
- Candidate model artifacts: `runs/cse_feb23_in_domain_trial_v2/`
- Existing CICIDS-to-CSE transfer result: `runs/cicids_to_cse_cic2018_v3/reports/external_cse_cic_ids2018_results.json`
