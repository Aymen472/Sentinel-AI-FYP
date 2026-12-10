# Phase 2 network IDS: unseen-attack research, version history (research only, not deployed)

The deployed network model is still the **frozen CICIDS Hybrid v4** (and UNSW Hybrid v3). Nothing below replaces it: the
Phase 7 SHA-256 checks on the frozen models are unchanged, and every research run re-hashed them at the end.

The question studied is: how well does the Hybrid (RF + XGBoost + DNN, CICIDS weights 0.5 / 0.25 / 0.25) catch an
attack family it never saw in training? Method: leave-one-attack-family-out on CICIDS2017 (corrected CICFlowMeter
release, 5 days). Every flow of the held-out family is a test flow; thresholds are set on benign validation flows only,
at a fixed false-positive budget (1% or 5%). Full results for v10 are in `REPORT.md` and `fusion_results.json` in this
folder; earlier versions' code and run folders stay on the local research branches.

| Version | What changed | Unseen-family result (CICIDS2017, 1% FPR) |
|---|---|---|
| frozen v4 (deployed) | production Hybrid | documented: dev split 99.26% accuracy at 4.40% FPR; unseen day (Friday) 0% / 2.14% recall |
| v5 (LODO candidate) | leave-one-day-out, 72 features | held-out days 0.07-51.7% recall; not better than v4 (see main README) |
| v6 | leave-one-family-out protocol, anomaly layer | most families detected; PortScan 0.3%. A duplicate audit found 97.5% of seen-PortScan test flows had an identical training twin under the Flow ID split |
| v7 step 1 | de-duplication, split by exact feature vector (leakage fix) | honest baseline: PortScan 9.5%, WebAttack 49%, Botnet 15.9% |
| v7 step 2 | + 6 connection-context counts over the last 100 flows | 83.7-100% per family; pooled recall 95.5%, FPR 1.04%, accuracy 98.49%, precision 93.63% |
| v8 | stress test: attack source IPs spread over 10 / 100 / 1000 / per-flow fake sources; joint CICIDS2017 + UNSW-NB15 training | PortScan fell from 84.0% to 16.6-44.0% and Patator to about 70% (single-attacker shortcut). Joint model with a per-dataset threshold: UNSW unseen 69.3% vs 65.8% single-dataset, CICIDS 98.0% vs 98.5% |
| v9 | + 5 destination-side features per target host (distinct ports, distinct sources, same-port share, time span) | PortScan 95.8-98.6% and stays about 96% under source spreading; Patator up to 98.8%; but Botnet fell to 12.2-29.5% |
| **v10 (best)** | two Hybrids (v7 features and v9 d features) trained on identical rows, scores averaged | PortScan 96.9%, Botnet 96.9%, Patator 79.3%, DoS / DDoS / WebAttack 100%, Infiltration 91.7%. **Pooled recall 98.2% at 0.99% FPR** (accuracy 98.89%, precision 94.65%); 97.8% with the attack spread over many sources. At 5% FPR every family is 98.3-100% |

Seen families (in training) for v10 at 1% FPR: recall 100%, FPR 0.99%.

## Limitations (measured, kept honest)

- **Split variance.** The v7 feature set alone gives 97.9% on unseen PortScan on the v10 split, but 84.0% on v7's own
  split; Patator ranges from 63% to 99% across splits. Small families (Botnet 736, WebAttack 104, Infiltration 36 flows)
  carry several points of uncertainty. Repeating over several split salts would firm up the numbers.
- **Few victim hosts.** Most CICIDS2017 attacks target a few hosts, so destination features may partly learn "this host
  is under attack".
- **Cross-dataset.** A CICIDS-only model thresholded on CICIDS normal traffic flags 46.2% of UNSW-NB15 normal traffic. A
  new network needs its own normal-traffic calibration.
- **Not live.** The context and destination features need a sensor that keeps per-host flow history; the Phase 3
  pipeline does not compute them yet, so v10 is not deployed.
- **Data quality found on the way.** UNSW-NB15 part 4: 31.8% duplicate rows (76.6% of attack rows). CSE-CIC-IDS2018:
  13-44% duplicates per day and 169,775 rows with conflicting labels. CICIDS2017: 0.73% duplicates, but 31.8% of
  PortScan flows are identical to benign flows in the 72 per-flow features.

## Reproduce

From `phase-2/sentinel-ai-ml` with the team venv (`.venv-team\Scripts\python.exe`) and CICIDS2017 in
`data/cicids2017_improved/`: `python generalisation_v10.py protocol` (refuses to overwrite a frozen protocol), then
`python generalisation_v10.py run` (about 3.5 hours on 8 cores, resumable from `fusion_results.partial.json`), then
`python generalisation_v10_report.py`. `generalisation_v6.py` to `generalisation_v9.py` are imported library code
(protocol, models, features); `audit_duplicates_v6.py` is the read-only duplicate audit.
