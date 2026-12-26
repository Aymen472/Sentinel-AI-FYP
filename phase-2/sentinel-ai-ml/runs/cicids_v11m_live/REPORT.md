# v11m (zero-day round 2): v11u recipe + normal traffic from a third network

Research bundle, not deployed. The live decider is still v11j.

- **Recipe:** same as v11u (`train_v11u_live.py`): CICIDS2017 Monday-Thursday, java5 features, v11 context features, and the
  owner's benign TRAIN halves (lab 21 Dec, home 23 Dec). It adds 60,000 benign flows from the 4 non-victim hosts of
  CSE-CIC-IDS2018 Friday-02-03 (seen after R1), with context computed per host capture.
- **Run:** `V11_LIVE_RUN=runs/cicids_v11m_live V11U_SETS=lab21,home23,cse18 V11U_BUNDLE=bundle_monthu_multi`.
- **Rows:** 489,520 training rows (85,037 attack). 104,483 of them are benign from owner + CSE-2018; this is the
  `owner_benign_train_rows` field, which in this run counts both. The `bundle` field in training_summary.json reads
  "monthu_local" because the label is fixed in code; the bundle folder is `bundle_monthu_multi`.
- **Thresholds:** op1 0.1395 and op5 0.0854. Each is the highest of the CICIDS, owner and CSE-2018 validation
  thresholds; CSE-2018 sets both.
- **Frozen production models:** re-hashed before and after training, unchanged (42 files).

## Results

Source: `phase-3/sentinel-ai-inference/parity/zero_day_r2_table.md` and `zero_day_r2b_table.md`.

| | v11j (live) | v11u (R1) | v11m |
|---|---|---|---|
| Owner held-out false alarms | 4.27% | 1.61% | **0.24%** |
| Lab steps caught | 4 of 5 (A4 missed) | 5 of 5 | 5 of 5 |
| R2b unseen CTU-13 bot flows caught (fixed threshold) | 27.2% | 19.0% | 23.8% |
| R2b unseen CTU-Normal false alarms (fixed threshold) | 0.38% | 0.09% | 0.065% |

v11m is not better than v11j on both counts: it catches fewer unseen bot flows. So it is not proposed as the live decider.
Model binaries stay local and are not in git; their hashes are in `bundle_monthu_multi/SHA256SUMS.json`.
