# Beacon v2 (zero-day round 2): learned "repeated contact" check

Research model, not deployed. Code: `phase-3/sentinel-ai-inference/beacon_v2.py`; training:
`parity/beacon_v2_train.py`; tests: `tests/test_beacon_v2.py` (4 tests).

- **Features.** Per (source, destination) channel, in 5, 30 and 120-minute windows: count, rate, the share of the host's
  flows going to this destination, distinct destinations, distinct ports, the gap median and spread, the share of gaps
  of 1 s or less, the bytes median and spread, the share of empty flows, the packet and duration medians, and
  persistence. No IP address or port number is a feature.
- **Model.** sklearn HistGradientBoosting.
  - Positives: CICIDS2017 Friday Botnet (736 flows) and CSE-2018 Bot C2 flows (150,000 sampled). Both are seen families.
  - Negatives: benign flows from CICIDS Mon-Fri, CSE-2018 and the owner's train halves.
- **Thresholds.** op1 1.35e-4 and op5 4.8e-5: the highest 1% / 5% benign-validation quantile over the three sources.
  They are very small numbers because the model is very confident on its training families.

## Results

| | Owner false alarms | Lab steps | R2b unseen bot flows | R2b CTU-Normal false alarms |
|---|---|---|---|---|
| beacon v2 alone, fixed threshold | 0.011% | A5 only | 21.9% | 0.065% |
| beacon v2 alone, per-site threshold | 1.48% | A3, A4, A5 | 39.7% | 1.60% |
| v11m + beacon v2, per-site threshold | 3.43% | 5 of 5 | 47.2% | 2.49% |
