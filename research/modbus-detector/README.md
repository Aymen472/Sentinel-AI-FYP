# Modbus detector (research, not live)

Read `v3_4/REPORT_V3_4.md` first (current version), then `v3_2/REPORT_V3_2.md`, `v3/REPORT_V3.md` and `REPORT.md` (version 2). This code is not connected to the live system.

- `modbus_detector.py`, `site_baseline.py`: the detector and the packet guard
- `model/`: frozen LightGBM model (its SHA-256 is checked on load)
- `results/`: every table quoted in the report, and the plans written before the final tests
- `experiments/`: scripts as they were run, in this order: `fetch, prep, runcfm, feats, assemble2, score_v4, train3, train4`, then
  `elegant_*`, `guard`, `leak`, `check_module`. They expect the data in `/root/data` and write to `/root/work`.
- Data sets are not included. Sources and terms are in the report.

- `live-lab/`: the current detector running live on a **simulated** water plant (a demonstration, not a measurement)
- `v3_4/`: current detector (attacks on ordinary computers, Siemens S7), built on `v3_2/` and `v3/`
- `v3_2/`: fewer false alerts, built on `v3/`
- `v3/`: version 3. Build the packet reader with `gcc -O2 -o pk3 pk3.c`

Tests: `pip install lightgbm pandas numpy scikit-learn pytest`, then `python -m pytest tests v3 v3_2 v3_4 live-lab` in this folder.
