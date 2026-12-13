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

## Summary and decision
| Item | Status |
|---|---|
| Official tool built and pinned (commit 98a5eba, digest-pinned JDK 8 image, offline, `--network none`) | Done |
| Units/naming (cause of the 35/79 WARN) | Solved by construction: 79/79 names, microseconds |
| Version gap vs the 2017 extractor | Visible: Bwd bulk ×3 filled (training always 0); URG never set (training 7.7%); Active-time medians differ |
| Same-flow parity with the training CSV | **Not measured** (official pcap download failed repeatedly) |
| Benign FPR, Java vs corrected CSV (first 22 min of Friday) | 24.5% vs 28.0%, a model limitation |

**Decision:** the Java CICFlowMeter stays an **offline research exporter**. It is **not wired live** (S3 not built). The Phase 3 live
CICFlowMeter WARN stays as it is.