# CERT r4.2 v2: user-week aggregation + sequence features (research)

Date: 2026-12-12. Protocol `protocol.json` frozen before any v2 feature was computed (SHA-256 `9e68af65…e10d46a`,
re-checked at run time). Input: v1's checksum-verified user-day table, read-only. Same chronological split and test period as v1.
v1 files and `phase-4/models/` were not modified.

## What changed vs v1
- Unit: user-**week** (Monday-start, never crossing a split). 68,245 user-weeks. Test: 17,359 weeks, 81 malicious (0.47%).
- 110 features: weekly sums (USB, after-hours file copies, external e-mail, attachments, job-site and cloud/leak web hits, logons on
  other PCs, …), day counts (USB days, job-site days, …), 2- and 4-week rolling deltas against the user's own previous weeks,
  and user/role z-scores against train-period normal weeks.
- Same IsolationForest settings, normal-only training, threshold at 1% FPR on validation normal weeks.

## Results (test period, used once)

| | ROC AUC [95% CI] | PR AUC | Precision | Recall | FPR | Alerts |
|---|---|---|---|---|---|---|
| **v2 user-week** | **0.764** [0.736, 0.803] | 0.0091 | 0.32% (1 of 308) | 1.23% | 1.78% | 16.5 per 1,000 users per week |
| v1 A(ii) user-day (context, different unit) | 0.819 [0.794, 0.844] | 0.0075 | 0.38% | 1.22% | 0.93% | 6.45 per 1,000 users per day |

Per-user block bootstrap CIs (2,000 resamples). Precision/recall CIs include 0.

Insiders detected in test (≥1 alerted malicious week): scenario 1: 1/7, **scenario 2: 0/10**, scenario 3: 0/1.
Validation (context): 5/15, 2/19 (median 2 weeks to first alert), 1/4.

## Honest reading
- **The weekly sequence features did not help.** AUC fell from 0.82 (day) to 0.76 (week), and scenario 2 (slow exfiltration) is
  still 0/10 in test. The pre-registered hypothesis is not supported.
- The test FPR (1.78%) came out above the 1% chosen on validation, so normal weekly behaviour drifts between late 2010 and 2011.
- A likely reason: unsupervised anomaly scoring treats scenario-2 behaviour (gradual job-site browsing, then USB copying) as
  within normal variation across 1,000 users. Detecting it probably needs the specific *pattern* (job-site browsing followed by
  USB + file copy weeks later), i.e. a sequence or rule model. That is not built here, so the result stands as it is.
- CERT r4.2 is synthetic. No real-world claim.
