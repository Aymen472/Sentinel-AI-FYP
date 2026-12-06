# Phase 3 exporter parity (L6a), 2026-12-06

## Summary

The adapter (`live_unit_adapter.py`) stays **off by default**: parity is not proven. The live Wi-Fi exporter could not be re-measured on this host, so the Phase 3 WARN text keeps the last measured value, **35/79**.

## Paired data available on this host

| Source | Available? |
|---|---|
| CICIDS2017 / any packet captures | No |
| Java runtime (to run the pinned CICFlowMeter reference) | No |
| Python `cicflowmeter` live exporter install | No |
| 23 Nov 2026 live-fixture evidence (`live_feature_compatibility_audit_v1.json`, `flow-extractor/`) | Not in this folder |
| CICIDS2017 extracted by **two exporters**: original extraction (`cicids_dev.csv`, the v4 training contract) and the corrected CICFlowMeter re-extraction (`CICIDS2017_improved.zip`, Engelen et al.) | **Yes, used** |

No download was needed. There is no CICIDS2017 pcap slice under 1 GB, and `C:` has only about 10 GB free.

## Method

The harness is `exporter_parity.py`.

- **Pairing:** pairs are matched on Flow ID and flow-start minute. Original timestamps are local ADT on a 12-hour clock, so `h < 8` is read as PM and then shifted +3 h to UTC. When several candidates share a key, the closest duration and forward-packet count wins.
- **Agreement rule:** a feature *matches* when at least 95% of held-out pairs agree within 1% relative error (or 1e-6 absolute).
- **Adapter fit:** a per-feature multiplicative correction (median ratio) is fitted on a seeded 50% calibration half. It is then evaluated before and after on the other 50%.
- **Strict view:** this view keeps only pairs with identical forward and backward packet counts. Those are almost certainly the same flow, so mismatched pairs cannot inflate the differences.

## Results

Source file: `parity_report_improved_vs_original.json`.

| View | Pairs | Features differing before | After adapter | Accepted |
|---|---:|---:|---:|---:|
| All matched pairs (99,844 of 119,603 reference rows, 83.5%) | 99,844 | 69 / 79 | 69 / 79 | 10 |
| **Strict same-flow pairs** | 32,438 | **62 / 79** | **62 / 79** | 17 |

- **Worst-matching features in the strict view** (share of held-out pairs that agree):

  | Feature | Agree |
  |---|---:|
  | SYN Flag Count | 0.1% |
  | PSH Flag Count | 5.8% |
  | Subflow Fwd Packets | 8.4% |
  | Subflow Bwd Packets | 13.5% |
  | Packet Length Variance | 15.3% |
  | ACK Flag Count | 16.1% |

  These are semantic differences, such as flag-counting rules, subflow definitions and the corrected first-packet and termination logic. A unit or scale factor cannot fix them, which is why the per-feature scale correction left the count at 62.
- **Accepted (already matching) features:** Source and Destination Port, Protocol, Total Fwd and Backward Packets, Flow IAT Min, Fwd IAT Min, URG/CWE/ECE flags, Fwd and Bwd Header Length, `min_seg_size_forward`, Active Std and Idle Std. These are written to `adapter_config_improved.json`.

## Conclusion

- Even a corrected version of the **same Java CICFlowMeter family** differs from v4's training contract on 62 of 79 features for the same flows.
- A seconds-to-microseconds or other per-feature scale adapter is therefore **necessary but nowhere near sufficient**. This supports keeping the live Wi-Fi path as a WARN and continuing to validate through CICIDS-contract replay.
- The adapter and harness are ready for real live-exporter pairs. To get them:
  1. Capture one short pcap.
  2. Run the live Python exporter and the pinned Java reference on it.
  3. Feed both CSVs to `evaluate_pairs(ref, cand, CICIDS_FEATURES, source_time_unit="s")`.
- Tests: `tests/test_exporter_parity.py` (7). These are synthetic self-tests: the harness flags a pure unit mismatch and the adapter fixes it, a semantic mismatch is never accepted, scales are fitted on the calibration half only, and the adapter is a no-op by default.
