# CERT r4.2 v3: per-user trailing baselines, supervised model and rules (research)

Date: 2026-12-19. Protocol `protocol.json` was frozen before any v3 feature or model was computed. v3 is the **third** look at the
same test period (after v1 and v2), so it is not a fresh holdout; per-scenario averages of
the malicious rows (all periods, test included) were also looked at just before the protocol was written. `phase-4/models/` was not touched and v3 is not deployed.

## Test period (2011-01-01 onward, 83,982 user-days, 246 malicious)
| Model | ROC AUC | PR AUC | Precision | Recall | FPR | Insiders caught (sc. 1 / 2 / 3) |
|---|---|---|---|---|---|---|
| v1 IsolationForest (earlier result) | 0.819 | 0.0075 | 0.4% | 1.2% | 0.93% | 2/7, 0/10, 1/1 |
| v3 IsolationForest, trailing own baseline | 0.817 | 0.0072 | 0.1% | 0.4% | 0.91% | 0/7, 0/10, 1/1 |
| v3 rules only | 0.543 | 0.0559 | 63.6% | 8.5% | 0.01% | 6/7, 3/10, 1/1 |
| v3 ensemble | 0.970 | 0.0871 | 2.9% | 10.6% | 1.03% | 6/7, 5/10, 1/1 |
| v3 supervised (primary by cross-validation) | 1.000 | 0.9943 | 18.2% | 100% | 1.32% | 7/7, 10/10, 1/1 |

On the 14 test insiders never seen as malicious in training the supervised model gives the same picture (recall 100%, precision 15.0%).

## Do NOT quote the 1.000 as detection quality
A near-perfect score was checked for leakage (`leak_check.py`, train+validation users only). It comes largely from how CERT was
generated: a normal user's daily number of web visits barely moves (z-score 0.00 at the 10th, 50th and 90th percentile for the
insiders' own normal days), while malicious days are shifted (-0.65 / 1.24 / 6.45). A model given **only the total number of web
visits** already reaches AUC 0.9955, PR AUC 0.87. Real people do not browse at a constant daily volume, so this would not carry over.
Without any total-volume feature the same check gives AUC 0.9935 but PR AUC 0.75 (all features: 0.96). Other generator
artefacts may remain in that number.

## What can be claimed
- Trailing baselines did **not** improve the unsupervised model (0.817 against 0.819).
- The scenario rules are the most useful honest result: 10 of 18 test insiders with 12 false alerts in 83,736 normal user-days.
  They were written from the public CERT scenario descriptions, so they fit these scenarios by design.
- The fixed-weight ensemble was worse than the supervised model alone.
- CERT r4.2 is synthetic. No real-world claim.
