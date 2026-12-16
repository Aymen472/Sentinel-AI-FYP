# Live exporter (item 7) — stage 1 notes (PAUSED 2026-12-12)

Item 7 (live CICFlowMeter feature mismatch + lab live-traffic test) was paused by the user's change of order,
right at the start of stage 1. Nothing live was changed. These notes record what had been collected so far.

## Collected so far
- `phase-3/sentinel-ai-inference/parity/` holds the earlier exporter parity study: `exporter_parity.py`,
  `adapter_config_improved.json`, `parity_report_improved_vs_original.json`, `REPORT.md`
  (documented result: 62/79 features still differ after the unit adapter; the project-wide limitation is
  35/79 feature differences on the live Wi-Fi exporter).
- `phase-3/sentinel-ai-inference/live_unit_adapter.py` and `flow_feature_map.py` implement the opt-in sec->us unit guard and
  the CICIDS contract mapping.
- Local pcaps that could be used for an offline Java-CICFlowMeter comparison (none are CICIDS2017 originals):
  `phase-2/module2_release_gate_v1/genis_assessment_v1/*.pcap(ng)` (DoS Hulk, SSH/SMB brute force, benign user/admin/background),
  `phase-2/module2_release_gate_v1/genis_expansion_v2/*` (slowloris, SSH/FTP brute force),
  `phase-2/module2_release_gate_v1/gotham_*.pcap` (IoT scanning/Mirai/CoAP).
- No CICFlowMeter `.jar` was found in the repository.

## Stage 1(b) findings, 2026-12-12 (research only, nothing installed)

**On this PC now:** no Java, no Npcap (no service, no `wpcap.dll`), no Wireshark/dumpcap/tshark, no CICFlowMeter
(jar or pip). Docker Desktop is installed. Windows' built-in packet capture `pktmon.exe` is present (needs admin).

**Official Java CICFlowMeter (github.com/ahlashkari/CICFlowMeter):**
- No GitHub releases or tags: it must be built from source (repo ≈31 MB, last push 2023-12-04, licence file not SPDX-detected).
- `build.gradle`: version 4.0, Java source/target **1.8**, Gradle wrapper **4.2** (`gradle-4.2-all.zip`, 94.1 MB,
  auto-downloaded). Gradle 4.2 only runs on **JDK 8**. Newer JDKs fail with this build file (`compile` configuration, `maven` plugin).
- Packet library: **jNetPcap 1.4.r1425**. Its Windows native DLL ships in the repo (`jnetpcap/win/…`) and loads the WinPcap API
  (`wpcap.dll`). On Windows 11 that means **Npcap installed in "WinPcap API-compatible mode"**, which needs admin. jNetPcap 1.4 is
  unmaintained (≈2014). Users commonly report Windows 10/11 DLL-loading problems, so the Windows route is the riskier one.
- Maven dependencies (log4j 2.11, guava, weka, tika, …) are fetched by Gradle on first build (roughly a few tens of MB).
- The pom builds both `CICFlowMeterV3-…` and `CICFlowMeterV4-…`. CICIDS2017's published CSVs were made in 2017 with the
  **original** tool. Master contains later changes, and the exact commit used for the 2017 CSVs is not published. So even the
  official tool is not guaranteed to reproduce the training contract exactly. The L6 parity study above already shows
  original-vs-corrected extractors differ on 62/79 features (strict pairs).

**Exact sizes (official sources):**

| Item | Source | Size |
|---|---|---|
| Eclipse Temurin JDK 8u514 (x64 MSI) | adoptium.net (api.adoptium.net) | 88.9 MB (zip 106.5 MB) |
| Npcap 1.90 installer | npcap.com | 1.33 MB (free edition: personal/internal use OK, admin install) |
| Gradle 4.2 distribution (via wrapper) | services.gradle.org | 94.1 MB |
| CICFlowMeter source | github.com/ahlashkari/CICFlowMeter | ≈31 MB |
| Alternative: Docker image `eclipse-temurin:8-jdk-jammy` | Docker Hub (official image) | 101.4 MB compressed |

**Options (recommendation first):**
1. **Recommended: run the official Java CICFlowMeter inside a Linux Docker container, offline on pcap files.**
   Build the official source with JDK 8 + Linux libpcap in a container. Nothing is installed on Windows except the image.
   Capture with Windows' built-in `pktmon` (`pktmon start --capture`, then `pktmon etl2pcap`, admin) or with Npcap/dumpcap, in rotating
   10–30 s files. Then feed the CSV rows to the existing receiver (`map_flow_to_cicids`). This avoids the jNetPcap-on-Windows problems and gives the
   same Java code as the reference. Cost: ~100 MB image + ~125 MB build downloads. Latency is file-rotation-bound (≈10–30 s), not real time.
2. Native Windows build: JDK 8 + Npcap (WinPcap-compatible mode) + Gradle 4.2. Same code, but more installs on the host,
   admin rights, and known DLL fragility.
3. Corrected fork (Engelen et al., "CICFlowMeter fixes", used for the *improved* CICIDS2017). This is cleaner code, but it does **not** match
   our training CSVs (that is exactly the 62/79 difference), so it would need retraining. That is out of scope (frozen models).
4. Keep the current Python exporter and document the 35/79 gap (status quo, WARN stays).

**What the user would need to approve for option 1:** pulling the Docker image (~101 MB) and fetching the source and dependencies
(~125 MB). Captures need admin (pktmon) or an Npcap install (1.33 MB, admin). For the lab traffic test, a second own device on the same Wi-Fi.

## Not yet done (resume here)
- a) Read `live_feature_compatibility_audit_v1.json`, `MODEL_MEASUREMENT_REASSESSMENT.md`, `shadow_measurement_v1.py`
  (not located under those names in a first search) and the live-exporter sections of `docs/PROJECT_ROADMAP_STATUS.md`.
- b) Check installed tooling: Java, Npcap, Wireshark/dumpcap; list downloads needed (official source:
  github.com/ahlashkari/CICFlowMeter) with sizes. Nothing downloaded.
- c) Per-feature agreement of a Java CICFlowMeter run vs the 79-feature training contract (only if a jar is available).
- d) Lab test design (second own device on the same LAN, or a host-only VM).
