# v11n: v11 recipe trained on Java CICFlowMeter flows (23 Dec 2026)

**Status: live SHADOW model since 23 Dec 2026** (`bundle_monthu`, op1, threshold 0.0220); frozen v4 stays the alert
decision. On the fair Mon-Thu comparison v11n op1 trades a little FPR (1.84% vs 0.44%) for full unseen-DDoS recall
(100% vs 89.9%) and some Botnet (8.8% vs 0%); see *Reading the result*. Rollback to v11j: set
`SENTINEL_V11_BUNDLE` to `runs/cicids_v11j_live/bundle_all` (its java5 threshold loads from `java_calibration.json`).

## What changed against v11j

v11j was trained on the corrected CICIDS2017 CSV and needed an adapter plus 8 zeroed columns to score Java
CICFlowMeter flows. v11n is trained on flows made by the **same exporter the lab path uses** (official Java
CICFlowMeter, image `sentinel-cicflowmeter:98a5eba`), so no adapter is needed.

- **Captures:** CICIDS2017 Monday to Thursday pcaps from the Hugging Face mirror `bencorn/CICIDS2017`; each file's
  SHA-256 equals the mirror's published value. Friday is the capture used in all earlier Friday tests.
- **Flows:** `phase-3/sentinel-ai-inference/parity/monday_pipeline.py` and `day_pipeline.py` (parts of about 1.8 GB,
  180 s warm-up and 150 s tail, a flow is kept only in the part where it starts).
- **Labels:** `build_cicids_java_days.py`: Flow ID + start minute against the corrected CSV of the same day. Flows
  with no labelled twin, more than one label or an "Attempted" label are marked DROP. They stay in the stream for the
  context features and are never trained or tested on.

| Day | Java flows | Kept | No twin | Mixed | Attempted |
|---|---|---|---|---|---|
| Monday | 453,589 | 415,200 | 38,389 | 0 | 0 |
| Tuesday | 386,796 | 360,193 | 26,541 | 0 | 62 |
| Wednesday | 776,992 | 697,086 | 74,218 | 0 | 5,688 |
| Thursday | 410,431 | 384,766 | 23,459 | 143 | 2,063 |
| Friday | 594,624 | 544,170 | 46,385 | 2 | 4,067 |

- **Zeroed columns:** only the 5 that have a single value in every labelled Mon-Thu Java row (Friday not looked at):
  Bwd PSH Flags, Bwd URG Flags, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate.
- **Recipe:** unchanged v11 (mean of Hybrid A and Hybrid B, split salt `cicids-v9`, same caps and seed).
  `train_v11_live.py` with `V11_SOURCE=java`. Training rows 385,037 (85,037 attack); 150,000 benign validation rows.
- **Thresholds:** op1 and op5 = 1% and 5% FPR on Mon-Thu Java benign validation rows. Friday was never used to choose
  anything.
- **Bundle:** `bundle_monthu` only. Friday is an unseen day; DDoS and Botnet are unseen families, PortScan is seen
  (Thursday "Infiltration - Portscan").
- Runner: `parity/v11n_supervisor.py`. All 42 frozen production files were re-hashed after training: unchanged.

## Result on the real Friday capture (same 544,088 labelled Java flows for every row)

Benign n = 222,546; DDoS n = 161,741; PortScan n = 159,065; Botnet n = 736. Brackets are Wilson 95% intervals.

| Model | Friday FPR | DDoS | PortScan | Botnet | Pooled recall |
|---|---|---|---|---|---|
| v4 + subflow adapter (frozen) | 21.76% [21.59, 21.93] | 99.99% | 100.00% | 100% (736) | 99.99% |
| v11j Mon-Thu, java5 | 0.435% [0.408, 0.463] | 89.90% [89.76, 90.05] | 99.93% | **0/736** [0, 0.52] | 94.66% |
| v11j all-days, java5 (live; Friday in training) | 0.719% [0.685, 0.755] | 94.88% | 100.00% | 99.86% (735) | 97.42% |
| **v11n Mon-Thu, op1** | **1.844% [1.789, 1.901]** | **100.00%** (161,741) | **100.00%** | 8.83% (65/736) [6.99, 11.10] | 99.79% |
| v11n Mon-Thu, op5 | 6.407% [6.306, 6.510] | 100.00% | 100.00% | 95.65% (704/736) [93.93, 96.90] | 99.99% |

Full numbers: `phase-3/sentinel-ai-inference/parity/v11n_friday_java_eval.json` and `friday_table.md`.

## Reading the result

- **Unseen DDoS is fully caught.** v11n op1 detects all 161,741 DDoS flows with Friday FPR 1.84%; v11j (honest
  Mon-Thu bundle) misses 10.1% of them at FPR 0.44%.
- **The FPR target (< 5%) is met at op1 but missed at op5.** op1 is the honest operating point for the target.
- **Unseen Botnet is still the weak point.** At op1 only 65 of 736 Botnet flows are caught; op5 catches 95.7% but at
  6.4% FPR. No threshold chosen without Friday gives both.
- **Trade-off, chosen for the shadow:** fewer DDoS misses, slightly higher FPR, Botnet still mostly missed at the
  target FPR. v11n op1 became the live shadow on 23 Dec because it stays well under the 5% FPR target with a threshold
  set on same-exporter traffic, and it misses no unseen DDoS flow.

## Limits

1. Labels come from matching Java flows to the corrected CSV; 6-10% of flows per day have no twin and are left out.
2. The Friday capture was also used to diagnose exporter differences in earlier work (v11j), so it is not a fully
   untouched test set for the project as a whole; nothing in v11n was chosen on it.
3. Only the Mon-Thu bundle exists. An all-days bundle would put Friday into training and could not be judged on it.
4. Context features use the Java start time, which has one-second resolution.

## Switch check (23 Dec 2026)

- `/health` on port 8000: bundle `monthu`, source `cicids2017_java`, op1, threshold 0.0220, exporter adapter none.
- 3,000 consecutive Friday Java flows (13:38-13:47, renamed to v4 column names) sent through `/predict/batch`: all
  3,000 scored; largest difference from offline scoring of the same rows 3.6e-06; benign alert rate 0.48% (2,721 benign).
- The live Python Wi-Fi exporter was not measured with v11n (nor with v11j).
