# S2: official Java CICFlowMeter in Docker, parity check (2026-12-12)

Research only. The live path is unchanged and nothing is wired to the receiver. Data: `java_cicflowmeter_parity_v1.json`
(harness `java_cicflowmeter_parity.py`).

## Build (S1)
- Source: github.com/ahlashkari/CICFlowMeter at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901` (master, no releases exist).
- Image `sentinel-cicflowmeter:98a5eba` (id `sha256:ccf43748…`, 389 MB) on `eclipse-temurin:8-jdk-jammy@sha256:1875de38…a1b7`.
  It is built with the project's own Gradle 4.2 wrapper. Build logs are `cicflowmeter-docker/build.log` and `build2.log`.
- One fix was needed: jNetPcap 1.4's `libjnetpcap.so` links to the unversioned `libpcap.so`, so I added a symlink to Ubuntu's `libpcap.so.0.8`.
- It runs offline only: `docker run --rm --network none -v <pcap>:/in/x.pcap:ro -v <out>:/out …`. Nothing is installed on Windows.
  The official `Cmd` reads `.pcap` only, not `.pcapng`.

## What could be measured
There are no CICIDS2017 pcaps on this PC, so the Java output **cannot be compared with the training CSVs on the same packets**.
Three proxies were measured on the GeNIS captures (SMB brute force, SSH brute force, background):

| Check | Result |
|---|---|
| A. Contract fit | Java columns map to **79/79** training features with 0 missing. Time features are already in **microseconds** (median multi-packet Flow Duration ≈1.9 ms to 2.1 s), so **no sec→µs conversion is needed**. That unit mismatch was the cause of the 35/79 WARN. |
| B. Structural signature vs training CSV (features always 0 in training) | Java breaks this on **5** features: Bwd bulk ×3 (training always 0, Java non-zero in 61% of flows), URG Flag Count (training 7.7% non-zero, Java always 0) and ECE (marginal). The team's Python extractor breaks it on 9. |
| C. Same packets, Java vs team Python extractor (sentinel-flow-candidate-v1) | 19,163 paired flows: **34/79 differ**. Strict same-flow pairs (17,190, identical packet counts): **20/79 differ**. Worst: Active Mean/Min/Max, Subflow ×4, Init_Win_bytes_backward, Packet Length Mean/Std/Var, PSH flags, Bwd bulk ×3, Down/Up ratio, act_data_pkt_fwd, Init_Win_bytes_forward, Average Packet Size. |

Pairing: 5-tuple plus start second. SSH pairs only 2,533 of 4,144 Java flows, because the two tools split TCP sessions differently (FIN/timeouts).

## Honest reading
- **Fixed:** the unit/naming problem behind the 35/79 WARN. The Java tool outputs the training units and names directly.
- **Not proven:** that Java output equals the training contract. Commit 98a5eba is CICFlowMeter-V4 master, and the 2017 CSVs were made
  by an earlier version whose commit is unpublished. B already shows version differences: Bwd bulk is filled here but always 0 in
  training, and URG is never set here but sometimes set in training. Active-time medians also look different (Java 3.1 s, training 2 ms).
- The Python extractor and the official Java tool still disagree on 20–34 of 79 features on the same packets. So the two exporters are
  not interchangeable, and it is unknown which one is closer to the 2017 extractor on the remaining features.
- **Decision under the agreed rule:** parity is **not clearly better** against the training contract (it cannot be measured here),
  so **S3 (live wiring) was not started**. The current live path and its WARN stay as they are.

## v2 final (partial), 2026-12-13: official CICIDS2017 Friday pcap
- **Source.** `Friday-WorkingHours.pcap` from the official CIC page. The user downloaded it in Chrome after the registration form; the file is pcapng.
  The download **failed repeatedly**: about 2.2 GB overnight, stalls at 1.97 GB and 4.3 GB, and Chrome removed the partial files. A complete,
  MD5-verified file was never obtained.
- **Prefix used.** A prefix was copied read-only with `pcap_prefix.py`, keeping whole blocks only; no corrupt block was found. It covers
  11:59:39–12:21:48 UTC (07:59–08:21 local), 1,579,708 packets → **11,726 Java flows**. The publisher MD5 cannot be checked on a prefix.
- **Flow-by-flow parity with the training rows was NOT measured.** The dev CSV's Friday rows are all attacks: Bot 12:34–15:59 UTC,
  PortScan 16:55–18:23, DDoS 18:56–19:16. None of them falls inside the prefix. So per-feature agreement with the training contract
  and v4 prediction agreement on the same flows remain **unmeasured**.
- **What was measured: benign traffic only.** Benign labels come from the corrected re-extraction, matched on Flow ID + start minute.
  Flows cut at the prefix edges are excluded.

  | Features scored by the frozen v4 hybrid | Benign flows | Alerts | FPR |
  |---|---:|---:|---:|
  | Official Java CICFlowMeter (this run) | 9,733 | 2,388 | **24.5%** |
  | Corrected re-extraction CSV, same window | 9,347 | 2,619 | **28.0%** |

  Both extractors give a similarly high false-positive rate, so it comes from the **model**, not from the Java tool. The setting is
  Friday-morning benign traffic, which is not in the dev CSV, scored at the very low threshold 0.0201. It is not a Java-exporter defect.
- Data: `java_cicflowmeter_parity_v2_prefix.json`. Harness: `java_cicflowmeter_parity_v2.py` (with a prefix window via
  `PARITY_PREFIX_JSON`) and `run_prefix_parity.ps1`. Prefix file: `phase-2/sentinel-ai-ml/data/cicids2017_pcap/` (gitignored).

## v3, 2026-12-14: same packets as CIC's official CSV, including attack flows (CSE-CIC-IDS2018)
Why 2018: the CICIDS2017 pcap link returns `HTTP 403 "Registration required"` to any client without the browser session,
so a resumable download was not possible without using the user's cookies, which we do not do. CIC publishes
CSE-CIC-IDS2018 in a public AWS bucket, with the raw pcaps and its own CICFlowMeter CSVs, and no login.
- **Packets.** Thursday 15-02-2018 `pcap.zip` (41.3 GB) member `pcap/UCAP172.31.69.25`. This is the web server attacked that day by
  DoS-GoldenEye and DoS-Slowloris. Only this member was fetched, by HTTP range (120.7 MB compressed, 189,153,280 bytes raw).
  **CRC-32 matches the zip directory** (`fetch_zip_member.py`).
- **Java run.** Image `sentinel-cicflowmeter:98a5eba`, offline. 424,625 packets (422,098 valid) gave **54,539 flows**.
- **Reference.** `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv` is CIC's official output. It has 1,048,575 rows (all hosts,
  as published) and no IPs or Source Port.
- **Matching** (`java_cicflowmeter_parity_v3_cse2018.py`):
  - Key: (Dst Port, Protocol, start second). The reference clock is shifted +4 h, the value with the most unique-key overlap.
  - Groups with the same number of flows on both sides are paired. One flow each gives a *unique* pair, with no feature used.
    Several flows are paired by Flow Duration rank, so Flow Duration agreement is biased for those pairs.
  - Result: **2,537 pairs** (560 unique, 1,977 rank-paired): **1,954 attack flows** (GoldenEye 1,433, Slowloris 521) and 583 benign.
    The other Java flows share a second/port with traffic of other hosts in the all-host CSV, so their group counts differ.

| Measure (78 features; Source Port absent in the 2018 CSV) | Result |
|---|---|
| Features matching (≥95% of pairs within 1%), all 2,537 pairs | 43/78 (35 differ) |
| Same, pairs with equal packet counts (2,236) | **57/78 (21 differ)** |
| Same, unique pairs with equal packet counts | 64/78 (14 differ) |
| Frozen v4 verdict agreement, Java vs official features (all pairs) | **99.29%** |
| Same, unique pairs / equal-packet pairs | 96.79% / 99.19% |
| v4 recall on the 1,954 DoS flows, official CSV vs Java | **100% vs 100%** (1,954/1,954 each) |
| v4 alert rate on the 583 benign flows, official CSV vs Java | 88.9% vs 89.2% (cross-dataset; see below) |

**What differs, and why.**
- **TCP flag counts.** In the CICIDS2017 training CSV and in the official 2018 CSV, all six flag columns are 0/1 only.
  The current official source (98a5eba) **counts** flags: ACK up to 4,748; SYN > 1 in 63% of flows.
  - Capping at 1 does not reproduce the official values. Official SYN = 1 in only 7.3% of these TCP flows, and ACK in 29.1%.
  - So the older CIC build used a different flag rule. It is not a unit or naming issue.
  - In the frozen v4 hybrid, swapping ACK Flag Count alone moves the median score by 0.30.
  - This is why raw scores differ (median |Δscore| 0.72: official median 0.92, Java median 0.17), while the alert/no-alert verdict
    still agrees on 99.3% of flows at threshold 0.0201.
- **Subflow, Active/Idle and Bwd bulk features.** These differ between the CIC version that made the CSV and the current source.
  The same version gap was seen in v1.
- **Benign alert rate 88.9% (official features).** The frozen CICIDS2017 model is being applied to another network and year. This is the
  documented cross-dataset limit, and both feature sources give it (88.9% vs 89.2%). It is a model property, not an exporter defect.

**Reading.** On the same packets, our Java build gives the same v4 verdicts as CIC's official CSV for 99.3% of flows, and the same
100% detection of the DoS flows. The training contract cannot be reproduced exactly by today's official source. The flag-count rule
and the subflow/active-idle logic changed between CIC releases. So a "drop-in" live exporter needs a **pinned older CIC
release** or a flag adapter validated against training rows, not just this build. Data: `java_cicflowmeter_parity_v3_cse2018.json`.
The frozen models' SHA-256 is unchanged (checked before and after in the script).

## v4, 2026-12-16: full CICIDS2017 Friday pcap, same flows as the training rows
- **Source.** `Friday-WorkingHours.pcap` (8,839,309,056 bytes) from a public Hugging Face mirror of CICIDS2017
  (`bencorn/CICIDS2017`). Its MD5 `7366c552425956e610bd69f57feb7e7a` **matches CIC's official checksum**, so the file is byte-identical
  to the registration-gated original. Download: `download_friday_hf.ps1` (resumable curl loop).
- **Two Java runs, merged.** Run 1 (whole file, 6 GB heap) stopped when Docker ran out of memory after flows starting ~18:15 UTC.
  Run 2 used only the tail from 17:50 UTC (`pcap_suffix.py`: 3,044,269 packets, 2 GB heap) -> 453,193 flows.
  `merge_friday_runs.py` takes run-1 flows that start before **18:00 UTC** and run-2 flows from 18:00 on -> **594,624 flows** for the day.
  Run 2's first 10 minutes are a warm-up, so no run-2 flow is cut at 18:00. Edge effect: run-1 flows still open when it stopped
  (long flows started before 18:00) can be shortened or missing; this touches only the end of the PortScan window.
- **Matching (training contract).** All `41,956` Friday rows of `data/cicids_dev.csv` (Bot 1,956, PortScan 20,000, DDoS 20,000) were
  searched in the Java output on Flow ID + start minute (+/-1 min, either direction): **41,224 matched (98.26%)** --
  PortScan 19,999, DDoS 19,997, Bot 1,228.
- **Per-feature agreement:** **24/79** features match on >=95% of pairs (rule: within 1% or 1e-6); 11 are exact on all pairs; 55 differ.
  Worst: ACK Flag Count (0.01% agree: flag counts vs 0/1, as in v3), packet-size/length means, Flow Bytes/s, subflow and other flag counts.
  So the 2017 extractor and today's source are **not feature-equivalent**, confirming v3 on the actual training packets.
- **Frozen v4 verdicts on the same 41,224 attack flows:** **100% agreement**; recall 100% (training rows) vs **100% (Java rows)**.
  Honest reading: the median absolute score difference is **0.82**, so the scores themselves move a lot; the verdicts agree because
  the attack scores stay above the very low threshold 0.0201. Verdict agreement here is not evidence of feature parity.
- **Benign FPR, full day, same frozen v4 and threshold:** Java flows labelled BENIGN via the corrected re-extraction
  (Flow ID + start minute): **31.69%** (70,543 / 222,627). Corrected re-extraction CSV itself: **28.29%** (81,642 / 288,544).
  Both are high, so the FPR is a **model** limitation on unseen-day benign traffic (as in the 22-min prefix: 24.5% vs 28.0%);
  the Java tool adds ~3.4 points.
- Data: `java_cicflowmeter_parity_v4_friday_full.json`. Frozen models' SHA-256 unchanged (checked in the harness).

## Exporter adapter v1, 2026-12-16 (`cicflowmeter_adapter.py`)
Deterministic, definitional rules only; derived on the Friday **Bot** pairs (and the 2018 v3 findings), evaluated on
**held-out** PortScan + DDoS pairs and benign Java flows starting >= 16:00 UTC. Frozen v4 unchanged (SHA-256 checked).
Data: `parity/cicflowmeter_adapter_eval_friday.json`; harness `parity/adapter_eval.py`; tests `tests/test_cicflowmeter_adapter.py`.

| Variant | Held-out features matching | Median score diff (attacks) | Recall PortScan / DDoS / Bot | Benign FPR afternoon | Benign FPR whole day |
|---|---:|---:|---|---:|---:|
| Java raw | 24/79 | 0.816 | 100 / 100 / 100% | 30.3% | 31.7% |
| **+ subflow** (Subflow = flow totals, as in 100% of training rows) | 24/79 | 0.816 | 100 / 100 / 100% | **21.4%** | **21.8%** |
| + flags 0/1 (cap counts) | 24/79 | 0.816 | 100 / 100 / 100% | 32.0% | 33.3% |
| + subflow + flags 0/1 | 24/79 | 0.816 | 100 / 100 / 100% | 24.1% | 24.3% |
| Corrected-CSV extraction (reference) | - | - | - | 28.6% | 28.3% |

- **Adopted: `subflow` only.** It lowers the benign false-positive rate by ~9 points on held-out traffic (below the corrected
  CSV's 28.6%) with no recall loss. Capping flags at 1 does not reproduce the training flags and makes FPR worse, so it is not used.
- **Not solved:** the x/79 count does not move, because the remaining gaps are packet-level (flows split/terminated differently,
  so packet counts differ) and the 2017 flag rule. The training CSV mostly sets exactly one flag per flow (e.g. PSH only, ACK only,
  SYN+ACK), which looks like flags of a single packet, not counts or presence; ACK alone moves the Bot median score by 0.44.
  Reproducing it needs the 2017 extractor's exact flag logic, which is not public in this build.
- **Use:** `score_pcap_java.py` (recorded capture -> Java -> adapter -> v4) for the lab test, and an opt-in hook in
  `live_flow_receiver.py` (`SENTINEL_CFM_ADAPTER=subflow`, applied only to CICIDS-named Java input; default off).

## Summary and decision
| Item | Status |
|---|---|
| Official tool built and pinned (commit 98a5eba, digest-pinned JDK 8 image, offline, `--network none`) | Done |
| Units/naming (cause of the 35/79 WARN) | Solved by construction: 79/79 names, microseconds |
| Version gap vs the 2017 extractor | Visible: Bwd bulk ×3 filled (training always 0); URG never set (training 7.7%); Active-time medians differ |
| Same-flow parity with the CICIDS2017 training CSV (v4, full Friday) | **Measured:** 41,224/41,956 training rows matched (98.26%); 24/79 features match; v4 verdict agreement 100%, recall 100% vs 100%, but median score diff 0.82 |
| Same-flow parity with CIC's official CSV, incl. attacks (CSE-CIC-IDS2018, v3) | **Measured:** 2,537 pairs, 1,954 DoS; v4 verdict agreement 99.29%; DoS recall 100% vs 100%; 57/78 features match on equal-packet pairs; flag-count rule differs |
| Benign FPR, Java vs corrected CSV | First 22 min: 24.5% vs 28.0%; full day: 31.7% vs 28.3%, a model limitation |

**Decision:** the Java CICFlowMeter stays an **offline research exporter**. It is **not wired live** (S3 not built). The Phase 3 live
CICFlowMeter WARN stays as it is.