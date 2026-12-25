# v11u: v11n recipe + the owner's own benign traffic (25 Dec 2026)

**Status: research only, not deployed.** The live decider stays v11j java5. Frozen models were hashed before and
after training: unchanged.

- **Script:** `train_v11u_live.py`.
- **Training data:** the same CICIDS2017 Mon-Thu Java rows as v11n: 300,000 benign and 85,037 attack (same seed, so
  the same sample). On top of that, 56,454 BENIGN flows from the TRAIN halves (earlier half by time) of the owner's
  21 Dec lab and 23 Dec home captures. Attacker flows are removed.
- **Validation:** 150,000 CICIDS benign rows and 14,176 owner benign rows (hash buckets).
- **Thresholds:** for each operating point, the higher of the CICIDS and owner thresholds.
  - op1 = **0.2014**: owner 0.2014, CICIDS 0.0424.
  - op5 = 0.0777: owner 0.0777, CICIDS 0.0042.
- **Files:** `bundle_monthu_local` (`v11_config.json`, `SHA256SUMS.json`; model binaries stay local),
  `training_summary.json`, `protocol.json`.

Results at op1 (full table: `phase-3/sentinel-ai-inference/parity/ZERO_DAY_20261225_REPORT.md`):

| | v11u op1 | v11j java5 (live) |
|---|---|---|
| Owner held-out benign FPR (lab + home later halves) | 1.53% | 4.11% |
| 21 Dec lab steps caught | A1, A2c, A3, A4, A5 | A1, A2c, A3, A5 |
| CICIDS Friday FPR / DDoS / Botnet (unseen family) | 0.35% / 99.997% / 0.0% | 0.72% / 94.88% / 99.86% (seen) |
| CSE-2018 Botnet day: C2 flows / FPR (independent) | 99.61% / 11.87% | 99.52% / 6.91% |

**Reading:** better on the network it learned, worse on a new network, and the unseen Botnet is still missed.
The lab held-out half is a time split of the same day and the same Wi-Fi as the training half, so it is not a new
network.
