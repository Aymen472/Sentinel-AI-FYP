# Modbus detector (research branch)

Read `REPORT.md` first. This code is not connected to the live system.

- `modbus_detector.py`, `site_baseline.py`: the detector and the packet guard
- `model/`: frozen LightGBM model (its SHA-256 is checked on load)
- `results/`: every table quoted in the report, and the plans written before the final tests
- `experiments/`: scripts as they were run, in this order: `fetch, prep, runcfm, feats, assemble2, score_v4, train3, train4`, then
  `elegant_*`, `guard`, `leak`, `check_module`. They expect the data in `/root/data` and write to `/root/work`.
- Data sets are not included. Sources and terms are in the report.

Tests: `pip install lightgbm pandas numpy pytest`, then `python -m pytest tests` in this folder.
