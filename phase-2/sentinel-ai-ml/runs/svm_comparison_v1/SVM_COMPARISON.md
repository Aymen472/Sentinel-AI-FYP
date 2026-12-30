# SVM compared with the deployed models

CICIDS2017 development sample, 17939 test connections, same split and threshold rule for all.

| Model | Accuracy | Attacks found | False alarms | Macro F1 | Training (s) |
|---|---|---|---|---|---|
| linear_svm | 97.19% | 97.38% | 3.73% | 0.9514 | 370.5 |
| rbf_svm | 99.20% | 99.93% | 4.40% | 0.9855 | 7.1 |
| random_forest | 99.23% | 100.00% | 4.60% | 0.9859 | 16.89 |
| xgboost | 99.78% | 100.00% | 1.30% | 0.9961 | 4.21 |
| dnn | 99.22% | 99.99% | 4.60% | 0.9857 | 27.65 |
| hybrid (deployed) | 99.26% | 100.00% | 4.40% | 0.9866 | - |

- Development sample of CICIDS2017, not an independent test. The SVMs were not tested on unseen attack days. Earlier project models trained without the Friday data found only 0% to 2.14% of its attacks.
- The test rows were already used once to report the hybrid, so this is a comparison, not new evidence for any model.
- The RBF SVM saw 15000 training rows and the other models 83721.
