# Sentinel-AI — Final 7-Module End-to-End Evaluation & FYP Defense Report

**Project Root:** `D:\Sentinel_AI_Project`  
**Latest Verification Run (UTC):** `2027-01-02T12:48:00Z` (`phase7_e2e_evaluation.json`)  
**Verdict:** `VERIFIED (FYP READY)` — **`21 PASS` | `2 WARN` *(measured limits)* | `0 FAIL`** (`129.7 s` total runtime; SHA-256 of the frozen models `7/7` and the live v11j files `8/8` match pinned values)  
**Current headline numbers:** Security Posture `90.9/100`, grade `A`, risk `MODERATE`; Operational Health `100.0`; Compliance `93.0%` (NIST `93.8%`, ISO `91.2%`); see §0.  
*Earlier verification history:* every 2026-12-06 run (Beats/Kibana TLS fix, L1–L4 hardening, L5 web MFA, L6 research) was also `18 PASS` | `2 WARN` | `0 FAIL`; the runs are archived in `reports\history\` (for example `phase7_e2e_20261206T143020Z_VERIFIED.json` and `phase7_e2e_20261206T171528Z_VERIFIED.json`). The numbers of those runs are kept in §3–§6 with their dates.

---

## 0. Current Verified State (2027-01-02): read this first

*Every number below is copied from the named file. Sections 1–6 below were written over several weeks and keep their dates; where a later number replaces an older one, this section wins. The frozen Phase 2 and Phase 4 models are unchanged (SHA-256 `7/7` match the pinned values) and `--mode batch --dry-run` is still `30` scored / `14` alerts. This is an academic prototype assessment, **not** an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.*

### Headline numbers

**Note on the files:** in the public repository, the Phase 5 and Phase 6 report files are from 20 December and the Phase 7 file is from 26 December. The newer ones describe the PC in detail, so they stay on that PC. The numbers below come from the newer ones.

| Area | Current value | Source |
|---|---|---|
| Phase 7 verification | `VERIFIED (FYP READY)`: **`21 PASS` / `2 WARN` / `0 FAIL`**, run `2027-01-02T12:48:00Z`, `5/5` core containers healthy. Since the run of 26 December, 01:06 UTC: `35` runs verified, `7` ended with one failed check (`6` timeouts on this busy laptop, `1` check that still expected the earlier decider) and `1` found the stack still starting | `phase-7\reports\phase7_e2e_evaluation.json`, `phase-7\reports\history\` |
| Overall SOC Security Posture | **`90.9/100`, grade `A`**, risk `MODERATE`, `0` penalty points; ±20% sensitivity on every constant: `90.3`–`91.5`, grade `A`. The value moves with every open alert | `phase-6\reports\executive_summary.json` |
| Posture pillars | Platform `100.0`, Network AI Defense `87.6`, Insider UEBA `84.5`, Compliance `93.0` | same |
| Operational Health | `100.0/100` | same |
| Phase 5 compliance | **`93.0%`** assessed = conservative (NIST CSF 2.0 `93.8%`, ISO/IEC 27001:2022 `91.2%`), evidence coverage `100%`; `24` Compliant / `5` Partially / `0` Non-compliant / `1` N/A (audit of `2027-01-02`) | `phase-5\reports\compliance_summary.json` |
| Network model v11j (decided live alerts from 23 to 26 December; second opinion since) | false alarms `4.90%` on the half of benign Monday CICIDS2017 flows kept for checking (Mon-Thu model; `4.93%` for the live all-days model); `0.435%` on Friday. Unseen in training: DDoS `89.90%`, Botnet **`0/736`**. CSE-CIC-IDS2018: false alarms `6.91%`. Home Wi-Fi, 25 min: `23` of `1,767` flows alerted (`1.30%`); after review `19` ordinary (`1.08%`), `2` linked to a real problem that is now fixed, `2` unexplained | `phase-3\sentinel-ai-inference\parity\v11_calibrate_java.json`, `parity\zero_day_table.json`, `reports\live_capture_20261223.json` |
| Network model v4 (frozen; second opinion, and decides replay rows) | dev split accuracy `99.26%`, FPR `4.40%` (XGBoost alone was better there: `99.78%`, `1.30%`). On the lab Wi-Fi it alerted on `88.2%` of baseline flows | `phase-7\reports\phase7_e2e_evaluation.json` |
| Earlier Phase 2 models (not v4) | unseen Friday: `0%` recall (Random Forest trained in time order) and `2.14%` (XGBoost trained without Friday); CICDDoS2019 Portmap `0.0113%` (a separate development model); CSE-CIC-IDS2018 `59.19%` recall at `32.56%` FPR (a separate 78-feature hybrid) | `phase-2\sentinel-ai-ml\reports\MODULE_2_FINAL_REPORT.md` |
| Phase 2 research v11 (study behind v11j) | unseen attack families **`98.4 ± 0.4%`** detected at `0.99%` benign FPR over 5 row splits; Patator `88.9 ± 9.1%`, Botnet `87.2 ± 12.7%`. Same capture and corrected CSV features only; with the live Java exporter the unseen Botnet result is `0/736` (row above) | `phase-2\sentinel-ai-ml\runs\generalisation_v11_multisplit\` |
| Phase 3 replay E2E (data path test, decided by v4) | `10/10` benign, `10/10` attack, `20/20` in ES; API median `367.95 ms`, flow → ES median `461.53 ms` in the latest run; `178`–`3,158 ms` in the `35` passing runs since 26 December, slowest when the laptop was busy. The same 20 CICIDS2017 rows every time, so this tests the path, not detection quality | `phase-7\reports\phase7_e2e_evaluation.json` |
| Live decider **v11m combo** (since 26 Dec; v11j, v4 = second opinion) on recorded lab attacks | verify fixture (100 flows of history per step): attack flows alerted A1 `0/6`, A2c `10/81`, A3 `28/42`, A5 `419/427`, A4 (SMB wrong passwords) `0/10`; `10` of `2108` other flows alerted (`0.474%`). **Limit:** A1 is missed with short history (after a restart); with the full capture before it `5/6` A1 flows alert. Thresholds were set on this capture's train-half benign flows, so this is a regression check, not an unseen test. Full lab slice through the API (47,117 flows): `99.78%` same decisions as offline, false alarms `0.90%`; CICIDS2017 Friday 3,000 benign flows `1.34%`; single flow `159 ms` (v11j `95 ms`). *History, v11j (decider 23-26 Dec) on the same fixture:* A1 `4/6`, A2c `42/81`, A3 `36/42`, A5 `362/427`, A4 `0/10`; `68/2108` other flows (`3.226%`) | `phase-7\reports\phase7_e2e_evaluation.json`, `phase-3\sentinel-ai-inference\v11j_decision_check.py`, `parity\combo_live_check_*.json` |
| Phase 3 throughput (one laptop, measured 19 December with v4 only) | API, 1 client: `1.5` → **`12.5` flows/s**, median `668.5` → `78.1 ms` after batch scoring; API, 32 clients `87.1` flows/s; receiver with ES writes, 4 clients `1.17` → `9.79` flows/s; bulk `POST /flows` (100 per request) with ES writes `35.3` flows/s | `phase-7\reports\throughput_20261219T054150Z_before.json`, `…055003Z_after.json` |
| Phase 4 insider model V3 (live, frozen) | synthetic V3 test data: accuracy `97.98%`, F1 `0.9242` (block CI `0.891`–`0.955`, `100` users), AUC `0.9981`. It does **not** transfer to CERT r4.2 (AUC `0.400`) and was not tested on SPEDIA | `phase-4\reports\sentinel_v3_evaluation.json`, `phase-4\research\cert_r42_v1\REPORT.md` |
| Phase 4, same method trained on SPEDIA 2025 (a separate model, not live) | accuracy `92.51%`, F1 `0.7606` (row CI `0.676`–`0.833`; **per-user block CI `0.541`–`0.913`**, only `11` users), FPR `2.92%`, AUC `0.9206` | `phase-4\reports\spedia_evaluation.json`, `bootstrap_ci.json` |
| Phase 4 live Windows rules v2 | false alerts from 9 December on: `83/163` → **`1/148`** normal user-hours; over the whole recorded period `154/290` → `33/247` (`13.4%`); `5/5` test-attack hours still caught; OTRF attack datasets `3/9` → `7/9`; live operator re-test `4/4`. Later rules: see the next row and the changes below | `phase-4\research\live_rules_v2\REPORT.md`, `phase-4\research\live_session_20261216\REPORT.md` |
| Phase 4 live insider rules on CERT (synthetic) | rules 2.5 + 2.8 + 2.9: **`20/22`** insiders (95% interval `72` to `97%`) at `0.393%` false alarms per normal user-day, second scoring. Older test on r5.2: rules 2.5 caught `44/99` | `phase-4\research\habit_model_v1\REPORT.md`, `phase-4\research\usb_change_v1\REPORT.md` |
| Phase 4 research, CERT r4.2 v4 (not deployed) | ROC AUC `0.994` [0.987, 0.999], PR AUC `0.670`, recall `82.1%` at `0.58%` FPR on held-out users and later months; unseen scenario 2: `0/10` | `phase-4\research\cert_r42_v4\REPORT.md` |
| Real-time alerting | alert → dashboard client median **`113 ms`** (p95 `163 ms`), `n=10` | `phase-7\reports\sse_latency_20261213T145654Z.json` |
| Kibana detection rules | **`15`** Sentinel-AI rules (5 added 2026-12-19: attack tool, audit log cleared, audit policy changed, new service, off-hours logon) | `phase-1\Sentinel AI\kibana\detection-rules\` |
| Backup and restore | daily snapshot (2 January: `176/176` shards, copy outside this PC checked by SHA-256 `7,522/7,522`); weekly restore drill (27 December) `168/168` indices, `1,109,287` documents, integrity gate `6,106/6,106` files before restore | `phase-5\docs\evidence\backup_status.json`, `restore_drill.json` |
| Vulnerability scan | Trivy, 26 December: `8` container images + `12` dependency files, `60` critical findings: `29` in the CICFlowMeter image, which was not in the earlier scan, `31` in other third-party images, `0` in the project-built images. On 19 December new base images had lowered the count from `69` to `24`. Some images were updated on 30 December and the full scan was not repeated since; `ID.RA-01` stays `Partially compliant` | `phase-5\docs\evidence\vulnerability_scan.json` |
| AI / LLM layer | see *AI and LLM layer* below | `phase-6\reports\` |
| CNI / ICS check | frozen v4 on public Modbus/TCP captures: **not usable** (threshold as deployed: `99.0%` false alerts; threshold re-set on attack-free captures: `6/20` attacks at `0.29%` FPR) | `docs\CNI_ICS_SCOPE.md`, `phase-3\sentinel-ai-inference\reports\ics_modbus_zero_shot.json` |

**How the posture got here.** `71.5` (C) on 14 December became `81.8` when replayed and synthetic data stopped counting. That is a correction of what the score measures, **not** a better detector. Insider rules v2, justified alert closures and new backup controls raised it to `89.4` (A) on 19 December. Since then compliance rose to `93.0%`. The 23 December live capture removed the 15-point deduction for an old capture, but its open alerts cost Network the maximum of 25 points, so the score was `86.2` on 26 December. On 30 December it was `82.0`: test alerts were open and the last live capture was more than 7 days old. After a new live capture on 1 January and the owner's justified closures it is `90.9`. Network has `4` open alerts and Insider `1` open high and `5` open medium (`30` closed with justification). These changes come from alert handling, **not** from better detection.

### Changes from 26 December 2026 to 2 January 2027

**1. Zero-day study, rounds R1 to R14 (finished; the target was not met).** The target was more than `95%` of malware flows caught and less than `5%` false alarms, on recordings no model had seen. Each round fixed its test recordings in writing before its design, and each test set was scored once. Ledger: `phase-3\sentinel-ai-inference\parity\ZERO_DAY_ROUNDS.md`; rounds 11 to 14: `ZERO_DAY_R11_PREREG.md` to `ZERO_DAY_R14_PREREG.md`.

| Round | Unseen malware | Live rule: malware flows caught | New idea of the round | Outcome |
|---|---|---|---|---|
| R3 | botnets (CTU-13) | `87.4%` | this rule itself (`52.2%` without host escalation) | became the live rule |
| R4 | banking trojans and loaders | `50.3%` | DNS evidence: `54.4%`, but `26.7%` false alarms | rejected |
| R5 | adware and coin miners | `1.43%` | hidden-channel evidence: `1.53%` | rejected |
| R7 | five mixed families | `69.8%` | each host compared with its own past: `71.0%` | runs as a silent shadow, never changes an alert |
| R10 | Sennoma, Emotet, WannaCry, Razy | `0.06%` | new flow model: `25.4%` | not live: misses lab steps A1 and A2c |
| R12 | four families | `10.2%` | new flow model, more training malware: `97.6%` | not live: `13.8%` false alarms on one normal network, misses A2c |
| **R14 (last)** | Miuref, Allaple, Cridex | **`5.6%`** | R12 model with limits learned per network: **`6.2%`** | not live: target clearly missed |

  - In these tests the thresholds were set on part of each network's own normal traffic. The live system uses fixed thresholds from the project's own network; with those, the R3 set gave `80.3%` instead of `87.4%`.
  - R1, R2 and R2b came before the live rule. R6, R8, R9, R11 and R13 failed their own design check, so their test sets were not scored in those rounds.
  - **The `97.6%` of round 12 must not be quoted alone.** Its families were like those in the training data. On the different families of round 14 the same flow model, with limits learned per network, caught `6.2%`, although its own design estimate was `88.1%`. The gain did not carry over.
  - The live rule also raised `27.9%` false alarms on one smart-light hub (Philips Hue) in round 14.
  - **Conclusion:** the live network rule detects botnet-like traffic. It is not a general detector of unknown malware. There is no round 15, and the live rule is unchanged.

**2. Insider rules 2.8 and 2.9 (live on the project PC since 2 January 2027).** Rule 2.8 reports an account that signs in on `3` or more PCs of other people for the first time within `30` days. Rule 2.9 is a small learned model of each account's own sign-in and USB habits. On seven CERT releases:

| Rules | Insiders caught | 95% interval | False alarms per normal user-day |
|---|---|---|---|
| 2.5 | `16/22` | `52` to `87%` | `0.282%` |
| 2.5 + 2.8 | `19/22` | `67` to `95%` | `0.299%` |
| **2.5 + 2.8 + 2.9 (live sign-in and USB rules)** | **`20/22`** | `72` to `97%` | `0.393%` |

  - **`20/22` is the result of the live sign-in and USB rules on synthetic CERT data. It is not a count of real insiders caught on the PC.** It is the second scoring: the first one had used event types that the live log does not have. Other rules had been scored on these releases before, so the test is only partly fresh.
  - Theft by upload to Dropbox (scenario 5) is missed: `0/2`.
  - Rule 2.8 cannot fire today, because only one PC sends its log. Rule 2.9 needs `30` days of records and a USB plug-in.
  - Earlier additions, live since 28 December: bait files and read-then-send (2.6) and protected files read by browsers, messengers, mail or sync programs (2.7). Each was shown in one announced live test on this PC; their false-alarm rate in daily use is not known (`phase-4\research\bait_chain_v1\REPORT.md`, `phase-4\research\upload_programs_v1\REPORT.md`).
  - Code: `phase-4\src\pc_visits.py`, `habit_model.py` and `habit_live.py`. Reports: `phase-4\research\pc_visits_v1\REPORT.md` and `phase-4\research\habit_model_v1\REPORT.md` (with `AMENDMENT.md` on the second scoring). The CERT data itself is not in this repository.

**3. Alerts for new programs (rules 3.0, live since 2 January 2027; report `phase-4\research\new_programs_v1\REPORT.md`).** A medium alert is raised when a program without a valid signature, new to the PC, starts with Windows or connects to the internet. The second part reads Sysmon, which was installed the same day (`docs\SYSMON_RUNBOOK.md`).
  - **They only alert; nothing is blocked.** They were tested only with the project's own harmless program: `1` medium alert for the startup entry after about `10` minutes and `1` for the connection after about `17` minutes.
  - **No false-alarm count exists yet.** The first `48` minutes gave `0` false alarms with `26` other programs, which says almost nothing about daily use. The PC's own history gives a rough upper limit of about `3` a day for the connection rule.
  - **No detection rate is claimed,** because no real malware was run. Attacks through signed programs or Windows' own tools are not seen.

**4. Parts taken from the group member's repository (Umair1103/Sentinel-AI) and adapted.** None of them changes a model or the scoring formula.

| Part | State | Measured |
|---|---|---|
| New dashboard page | live at `/`; the earlier page stays at `/classic` | checked view by view, open points in `phase-6\DASHBOARD_FEATURE_CHECKLIST.md` |
| Settings overview, activity log, report history, evidence per computer | live, read-only | the page also states the coverage: `10` of `93` ISO 27001 controls and `19` of `106` NIST CSF subcategories |
| Start of the network AI after sign-in, daily compliance check | scheduled tasks, no live capture | |
| Counting rules for scans, floods and repeated logins | **not live**, offline test | `3` of `5` usable lab attacks; `4` false alerts in about `41 h` of CICIDS2017, `0` on home Wi-Fi (`25 min`) |
| Near-live capture, decided by the v11m combo | **not running**, two dry runs of `5` minutes | `803` connections, `17` low alerts, `0` slices dropped; no attack was sent through it |
| Counter for large uploads | **test stage**, local file only | `1` alert in `43.6 h` of recordings, and it was false; no detection rate |
| Citizen database monitoring | **demo** with `5,000` made-up people, not scored | attack demo fired `6` of `7` rules, normal use `0` alerts |
| Packages for other Linux and Windows computers | connection check tested | never installed on a second computer |
| SVM comparison on the development split | comparison only | linear `97.19%` (FPR `3.73%`), RBF `99.20%` (`4.40%`), deployed hybrid `99.26%` (`4.40%`) |

**5. Other changes**
  - **Industrial tab:** the dashboard shows a separate Modbus detector that runs on a **simulated plant**. Its code is not in this repository and it is not scored. It shows that the detector runs, not how accurate it is.
  - **Newer versions:** Authelia, Caddy and the CICFlowMeter image were updated on 30 December. Known critical findings in the CICFlowMeter image fell from `29` to `1`, with identical output on `5` recordings. The login test passed `13/13`.
  - **Unit tests:** `351` ran on 2 January and all passed or were skipped (`16` skipped). `tests\test_cni_client.py` needs `pytest` and is not counted.

### Changes on 2026-12-26

- **Alert severity follows the deciding model.** v11j scores are lower than v4 scores, so with the old limit of `0.90` only `2` of the `3,630` lab attack flows were `high`, and none of the SYN flood. E-mail, dashboard push and playbooks start at `high`. For v11j the limits are now `0.60` (high) and `0.45` (medium); v4 decisions keep `0.90` and `0.75`. The models and the alert threshold did not change.
  - Lab flows that are now `high`: A1 `3/6`, A2c `26/81`, A3 `32/47`, A5 SYN flood `2,046/3,484`. A4 stays undetected by the network model. The limit was chosen on this capture, so this is not an independent test.
  - Normal flows that are now `high`: `2,742` of `142,834` on the lab Wi-Fi (`1.92%`; `2,723` of them from one local server), `4` of `1,767` at home (`0.23%`), `62` of `222,625` on Friday (`0.03%`) and `17,958` of `452,922` on Monday (`3.97%`). On the lab network this would have meant an e-mail in every 5-minute window. Source: `phase-3\sentinel-ai-inference\parity\severity_v11j_eval.json`.
- **Ports 9200 and 8002 are closed to other machines** (bound to `127.0.0.1`, like Kibana and the dashboard). To open them on purpose for a test: `docs\LAB_ATTACK_TEST_RUNBOOK.md`, section 8.
- **The verification now tests v11j,** and both WARNs are calculated from saved measurements, so they turn into PASS if the targets are ever met.

### AI and LLM layer (Phase 6)

| Feature | Model | Data path | Measured |
|---|---|---|---|
| **Ask Sentinel** chat + **Investigate** agent | Google Gemini (`gemini-3.8-flash`, switches to `gemini-3.5-flash-lite` after `20 s`); local Ollama `qwen2.5:1.5b` when no key or the free quota is used up | fixed **read-only** Elasticsearch tools; user names and IPs masked before any cloud call; counts and numbers are worded by code, not the model | Gemini, `46` questions, main answer correct by hand review: `45/46` before the fixes, `46/46` after them (the second run is not blind). `gemini-3.5-flash-lite` gave all answers of the second run. The review was done by an AI assistant; a person should check it too. Question routing: `82` questions, `30` → `79` correct on the first run of the new router (development check, same author) |
| Alert explainer (Explain button) | local Ollama `qwen2.5:1.5b`, CPU only | local only | `50` alerts: `0%` answers with an unsupported IP, event ID or number; median `31.7 s` (`phase-6\reports\ai_evaluation.md`) |
| Compliance RAG | BM25 over Phase 5 audit results, policies, evidence and the official NIST CSF 2.0 text (ISO 27001 titles only) | local only | `30` questions, top-3 hit `63.3%` → **`96.7%`**, MRR `0.617` → `0.883` (`phase-6\reports\rag_evaluation.json`) |
| PDF assessment report AI section | local Ollama | local only | not evaluated separately |

- The Gemini key lives only in the git-ignored `phase-6\.env.gemini`; set or replace it with `scripts\set_gemini_key.ps1`. `SENTINEL_CHAT_PROVIDER=local` turns every cloud call off.
- **Honest caveat:** on Gemini's free tier Google may use submitted prompts to improve its products. Names and IPs are masked, but event text still leaves the PC. Alert explanations and the PDF report never use the cloud.

### Still open (honest limitations; full list in §4)

- **Network generalisation:** the zero-day rounds did not reach their target. On new malware the live rule caught between `0.06%` and `87.4%` of malware flows, depending on the family, and `5.6%` in the last round. False alarms can be high on some networks (`27.9%` on a smart-light hub). The second-opinion model v11j caught `0/736` flows of a Botnet it had never seen and raised `6.91%` false alarms on CSE-CIC-IDS2018.
- **Friday is not a fully independent test:** that capture was also used to find which features the exporter calculates differently. `4.90%` (Monday) is the fairer false-alarm figure.
- **SHAP reasons explain v4,** not the decision of the v11m combo.
- **Port-number shortcut (v4):** SHAP shows port features as the top reason in `62.7%` of explained alerts.
- **Flow exporter (Phase 3 WARN):** `55/79` features differ between the official Java CICFlowMeter and the CICIDS2017 training CSV on `41,224` matched Friday flows. The older figure of `35/79` for the live Python exporter comes from a November audit whose measurement file is not in this repository.
- **Insider rules** were designed and tested on this one PC's data and on synthetic CERT data. No real insider was ever scored. On the log of real cloud-storage users the file rules alert on `17.0%` of normal user-days (target `0.5%`), so they suit only a small, rarely used folder.
- **New-program alerts** have no false-alarm count and no detection rate yet.
- **MFA (`PR.AA-03`)** covers web access to the dashboard and Kibana only; the ES API, Windows logon and loopback access are not behind MFA.
- **SOAR-lite** recommends containment but never executes it. **ICS/OT** protocols are out of scope for the trained models; the Modbus detector in the dashboard runs only on a simulated plant.

### Lab test of 21 December, and future work

- **Lab attack test: done on 21 December** with a second device. v11j alerted in 4 of the 5 attack steps that had attacker traffic (`107/146` attack flows without the SYN flood, `73.3%`; `93.0%` with it). v11j ran as the second opinion that day, not as the decider. The insider rules caught the fifth step, SMB wrong passwords.
- **Also done:** disk encryption, a minimum password length and real e-mail alerts.
- **Future work:** a false-alarm count for the new-program alerts after some weeks of use, a second computer that sends its log, a test of the USB rules with a real drive, a lower false-alarm rate on networks the model has not seen, and a heartbeat service outside this PC.

---

## 1. Executive Project Overview (Phases 1–7 Architecture)

Sentinel-AI integrates seven modular layers into a cohesive, security-hardened cybersecurity monitoring, AI detection, and compliance-auditing prototype:

1. **Phase 1 — ELK Foundation & Security Hardening (`phase-1\Sentinel AI\`):** Dockerized Elastic Stack `9.5.2` (`sentinel-elasticsearch`, `sentinel-logstash`, `sentinel-kibana`) secured with PKCS#12/PEM TLS on all four hops (Elasticsearch HTTPS, Logstash → ES, Winlogbeat → Logstash Beats `5044`, Kibana HTTPS `5601`; one CA, `elasticsearch-ca.pem`), enforced `elastic` authentication (`401` on unauthenticated calls), and automated Logstash ingestion.
2. **Phase 2 — AI Datasets & Hybrid Training (`phase-2\sentinel-ai-ml\`):** Python `3.9.13` pipeline producing a 79-feature weighted soft-voting binary hybrid (`RF 0.1 + XGBoost 0.1 + DNN 0.8`, threshold `0.020119`) and a 15-class XGBoost attack-family model.
3. **Phase 3 — Real-Time Network Inference & Alerting (`phase-3\sentinel-ai-inference\`):** Inference API (`port 8000`) and Flow Receiver (`port 8001`) scoring network flows and indexing ECS-formatted alerts into `sentinel-ml-alerts` over verified HTTPS.
4. **Phase 4 — Insider Threat Detection UEBA V3 (`phase-4\`):** Dual-baseline (`per-user + role`) + Isolation Forest risk engine (`0–100`, 4 severity tiers, human-readable trigger reasons), benchmarked chronologically on both real **SPEDIA 2025** SIEM logs (`Zenodo 15495572`) and **Sentinel-AI V3** multi-session operational profiles (`sentinel-insider-alerts`).
5. **Phase 5 — Evidence-Driven Compliance Auditing (`phase-5\`):** Automated + manual 30-control evaluator mapping **NIST CSF 2.0** (19 controls) and **ISO/IEC 27001:2022** (11 controls) across all 5 statuses (`Compliant`, `Partially compliant`, `Non-compliant`, `Insufficient evidence`, `Not applicable`), running as a Docker microservice on `port 8002` (`sentinel-compliance`) and indexing into `sentinel-compliance-*`.
6. **Phase 6 — Unified SOC Dashboard & Executive Reporting (`phase-6\`):** Dockerized web dashboard (`sentinel-dashboard`, `port 8080`) aggregating live ES telemetry across Phases 1–5, generating multi-format executive reports (`PDF`, `HTML`, `Markdown`, `PNG`, `JSON`), and provisioning **`Sentinel-AI Unified Executive Dashboard (Phases 1-5)`** in Kibana.
7. **Phase 7 — Complete End-to-End Evaluation & Verification (`phase-7\`):** Automated cross-phase verification harness (`run_e2e_evaluation.py` + `verify_all_phases.ps1`) auditing container health, TLS/auth/secret hygiene, artifact SHA-256 hashes, live E2E inference, and endpoint responsiveness.

---

## 2. Live 7-Phase End-to-End Verification Scorecard

*(Measured directly from `verify_all_phases.ps1` → `phase7_e2e_evaluation.json`, run `2027-01-02T12:48:00Z`. Latencies depend on how busy this one laptop is. Under heavy load the Phase 3 replay has failed several times on a timeout; those runs are kept as `ATTENTION`.)*

| Phase | Verification Check | Status | Latency | Observed Result |
|---|---|---|---:|---|
| Phase 1 | Docker Containers Healthy (All 5) | **PASS** | `621.49 ms` | healthy=5/5 |
| Phase 1 | Elasticsearch Verified HTTPS (CA Cert) | **PASS** | `44.50 ms` | ES 9.5.2 HTTP 200 |
| Phase 1 | Elasticsearch Auth Enforced (401 Unauth) | **PASS** | `44.49 ms` | Unauthenticated HTTP=401 |
| Phase 1 | Kibana API Status | **PASS** | `2,117.75 ms` | HTTP 200 |
| Phase 1 | ES/Kibana/Compliance/Dashboard Ports on 127.0.0.1 Only | **PASS** | — | elasticsearch=127.0.0.1:9200, kibana=127.0.0.1:5601, compliance=127.0.0.1:8002, dashboard=127.0.0.1:8080 |
| Phase 1 | Secret Hygiene (.gitignore & Share Zips) | **PASS** | — | .gitignore_protected=True, zip_secret_leaks=0 |
| Phase 2 | Frozen Model Artifacts & SHA-256 Check | **PASS** | — | 6/6 artifacts match pinned SHA-256; dev_acc=99.26%, fpr=4.4% |
| Phase 2 | Live v11j Model SHA-256 Check | **PASS** | — | 8/8 bundle files match pinned SHA-256 |
| Phase 2 | Generalization to Unseen Attacks/Networks (v11j, saved results) | **WARN** | — | v11j saved results on unseen data: recall DDoS 89.90%, Botnet 0.00% (Mon-Thu model on Friday); false alarms on another network (CSE-CIC-IDS2018) 6.91%. Targets: recall >= 95%, false alarms < 5%. |
| Phase 3 | Standalone 20-Flow Live Inference -> ES E2E | **PASS** | `461.53 ms` | batch=p3-e2e-3a82249a5b, benign=10/10, attack=10/10, ES retrieved=20/20, API med=367.95ms, E2E med=461.53ms |
| Phase 3 | Live Decider v11m_combo on Recorded Lab Attacks | **PASS** | `63,428.03 ms` | attack flows alerted (high): A1 0/6 (0), A2c 10/81 (1), A3 28/42 (1), A4 0/10 (0), A5 419/427 (358); normal flows alerted 10/2108 (0.474%); combo: A1 not required (fixture has 100 flows of history; with the full capture before it 5/6 A1 flows alert); A4 missed as by v11j |
| Phase 3 | Flow Exporter vs Training Features (saved comparison) | **WARN** | — | 55/79 features differ between the official Java CICFlowMeter and the CICIDS2017 training CSV on 41,224 matched Friday flows (rule: 95% of flows within 1%). The live Python Wi-Fi exporter was not re-measured. |
| Phase 4 | Insider ES Index Health (sentinel-insider-alerts) | **PASS** | `2,052.08 ms` | index=sentinel-insider-alerts, doc_count=257 |
| Phase 4 | UEBA Batch Scoring Dry-Run (30 Sessions) | **PASS** | `4,341.04 ms` | scored=30, alerts=14 |
| Phase 4 | Model Manifest SHA-256 Integrity | **PASS** | — | bundle_sha256_match(manifest+pinned)=True (82c453fb428a7b9c...) |
| Phase 5 | Compliance Container /health (Port 8002) | **PASS** | `18.68 ms` | status=ready, controls=30 |
| Phase 5 | NIST CSF 2.0 + ISO 27001 Dual Audit Endpoint | **PASS** | `60.44 ms` | assessed=93.0%, conservative=93.0%, coverage=100.0% |
| Phase 5 | Live HTML Report & Read-Only Auditor CSV | **PASS** | `32.09 ms` | /report HTTP=200, manual_csv=True |
| Phase 6 | Unified Dashboard Container /health (Port 8080) | **PASS** | `32.98 ms` | status=ready, es=True, kibana=True |
| Phase 6 | Unified /api/snapshot Multi-Phase Data | **PASS** | `53.88 ms` | mode=docker, telemetry=1299942 |
| Phase 6 | Dashboard UI & PDF/HTML/MD/PNG Routes | **PASS** | — | routes={'/': 200, '/report/pdf': 200, '/report/html': 200, '/report/md': 200, '/report/chart.png': 200} |
| Phase 6 | Kibana Unified Executive Dashboard | **PASS** | `2,142.35 ms` | id=sentinel-ai-unified-executive-v1, panels=6 |
| Phase 6 | Live Local CNI Host Connected (this PC) | **PASS** | `37.87 ms` | winlogbeat_events=1117426, channels=['Security', 'Windows PowerShell', 'System', 'Application'], ueba_live_sessions=226 |

### Live Indexed Telemetry Counts (Phase 1 Elasticsearch, run `2027-01-02T12:48:00Z`)
- `sentinel-auth-*`: **`28`**
- `sentinel-windows-*`: **`1,290,988`**
- `sentinel-ml-alerts`: **`8,708`**
- `sentinel-insider-alerts`: **`257`**
- `sentinel-compliance-controls`: **`750`**
- `sentinel-compliance-summary`: **`25`**
- `sentinel-executive-reports`: **`3`**

---

## 3. Consolidated AI & Compliance Evaluation Summary

### Phase 2 — Network Intrusion Hybrid (`CICIDS2017`)
- **Held-Out Dev Split (`17,939` rows — identical-vector-grouped):** Accuracy `99.26%`, Balanced Accuracy `97.80%`, Macro-F1 `0.9866`, Attack Recall `100.0%`, FPR `4.40%` (`TN=2,868`, `FP=132`, `FN=0`, `TP=14,939`).
- **Documented Stress Tests of earlier models (Kept Honest; these are not v4 results):**
  - Random Forest trained in time order (July 7 Friday absent from training): `0%` recall (`0.95` threshold); XGBoost trained without Friday: `2.14%` recall.
  - Separate development model on external `CICDDoS2019` `03-11/Portmap.csv` (`181,894` rows): `0.0113%` recall (`2.59%` accuracy).

### Phase 4 — Insider Threat UEBA V3 (Chronological Zero-Leakage)
*The same method was trained separately on each dataset. The live model is the one trained on the synthetic V3 data (Track B). The Track A figures belong to a separate SPEDIA model.*

| Track | Dataset | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Track A (Real Logs)** | SPEDIA 2025 (`454` held-out hourly user windows) | `92.51%` | `83.08%` | `70.13%` | `0.7606` | `2.92%` | `0.9206` | `0.8254` |
| **Track B (Operational)** | Sentinel-AI V3 (`1,040` held-out sessions, 4 roles) | `97.98%` | `93.43%` | `91.43%` | `0.9242` | `1.00%` | `0.9981` | `0.9872` |
| **Track B (5-Seed Mean)** | Seeds `42, 101, 202, 303, 404` | `—` | `91.37%` | `95.14% ± 4.39%` | `0.9311 ± 0.0151` | `1.42%` | `0.9976` | `—` |

### Phase 5 — Honest Dual-Score Compliance Posture (`30` Controls)
- **Overall (`29` applicable, `29` assessed), audit of `2027-01-02`:** **Assessed Compliance `93.0%`**, **Conservative Readiness `93.0%`**, **Evidence Coverage `100.0%`** *(NIST CSF 2.0 `93.8%`, ISO/IEC 27001:2022 `91.2%`)*; band `STRONG POSTURE (Prototype Assessment)`. The formula and weights did not change. *Update 2026-12-19:* `79.8%` to `86.8%` through verified backups, an integrity check before restore, a weekly restore drill and an asset register; automated probes read these from evidence files and lower the status again when the evidence gets old. *Update 2026-12-14:* eight NIST rows were aligned with the official CSF 2.0 text (`phase-5\docs\standards\README.md`), which lowered readiness from `81.6%` to `79.8%`.
- **Status counts:** `24 Compliant`, `5 Partially compliant`, `0 Non-compliant`, `1 Not applicable`, `0 Insufficient evidence`.
- **`PR.AA-03` (MFA) is `Partially compliant`, not `Compliant`:** password + TOTP now guards web access to the dashboard and Kibana (L5; automated test `14/14` PASS, evidence `phase-5\docs\evidence\PR.AA-03_mfa_web_access_test.json`). The ES API `9200`, Windows logon, the Phase 5 API `8002` and local loopback access are not covered. *History:* before L5 it was `Non-compliant` (overall `78.9%`, NIST `77.5%`, `17/11/1/0/1`). Sources now: `8` automated-live, `9` automated-config, `13` manual-auditor.
- **`A.8.20` history (kept honest):** earlier on 2026-12-06 the new per-hop probe marked `A.8.20` `Partially compliant` (overall `76.3%`, ISO `73.5%`) because Winlogbeat → Logstash Beats (`5044`) and Kibana (`5601`) were plaintext. After TLS was enabled on both hops, `A.8.20` is **`Compliant`**: all 4 hops are encrypted, and the Beats and Kibana hops count only when a live CA-verified TLS connection succeeds (not a config string match).
- **Evidence integrity:** `13/13` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by an automated probe. Manual rows are self-attested by the FYP team, not a third-party audit.
- **Disclaimer:** Academic assessment prototype — not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.

### Phase 6 — Dual SOC Scoring (Security Posture vs Operational Health)
- **Update 2026-12-19:** posture now counts live data only (replayed flows and synthetic `EMP_` sessions are shown but not scored; a live capture older than 7 days costs 15 points). On the same data: `81.8/100`, Grade `B`, risk `MODERATE`; Network `85.0`, Insider `66.5`, sensitivity `80.4`–`83.2`. This corrects the scoring, it does not make the detectors better. The values below are from before the correction.
- **Security Posture:** **`71.5/100`, Grade `C`**, risk `HIGH` (raw weighted `71.5`, no penalties: `0` Non-compliant controls). **Operational Health:** **`100.0/100`**.
- **Risk label is borderline:** `HIGH` applies when open high-severity insider alerts exist and the score is `< 72`; at `72.0` the label was `MODERATE`; after the NIST alignment (2026-12-14) the score is `71.5`, so it is `HIGH` again. No rule or constant was changed. *History:* `66.2`, Grade `C`, risk `HIGH` (raw `71.2` − `5.0` MFA penalty) before L5.
- **Pillars:** Platform & Live CNI Telemetry `100.0`, Network AI Defense `73.1`, Insider Threat UEBA `37.0`, Compliance & Governance `79.8`.
- **Sensitivity (±20% on each constant):** `69.3`–`74.8`; the grade stays `C` across that range, but the risk label can be either `HIGH` or `MODERATE`. Most influential: `ins_high_cap`, `w_insider`. *(Before L5: `63.4`–`68.9`, grade `C`/`D`.)*
- **Triage integrity:** every triage write needs a per-analyst token (`X-Sentinel-Token`). Only a salted PBKDF2-SHA256 hash is stored, the token is compared in constant time, and the analyst name comes from the token rather than free text. A closure also needs a justification of at least `10` characters (`HTTP 400` otherwise). Every attempt (`200`/`400`/`401`/`503`) is appended to `alert_triage_audit.jsonl` with analyst, client IP and result. With no analysts configured, triage writes are refused (fail-closed). Unjustified closures do not reduce the score.
- **Unknown pillars:** if Elasticsearch is unreachable, unknown pillars are excluded rather than scored as zero, and `score_completeness_pct` is shown.
- **MITRE ATT&CK:** analyst-defined mapping (`sentinel-attack-map-1.0`), not vendor-validated. `130` network alert documents + `21/21` insider alerts tagged, `14` techniques across `10` tactics — network `T1499.002`, `T1498`, `T1110.001`, `T1190`, `T1046` (direct), `T1071.001`, `T1204.002` (approximate); insider `T1078` (approximate), `T1213`, `T1005`, `T1048`, `T1021`, `T1110`, `T1059.001`. Shown in the **MITRE ATT&CK** part of the dashboard. *Update 2027-01-02:* `17` techniques across `10` tactics observed.

### Platform Hardening & Engineering Evidence (2026-12-06)
- **Least-privilege service accounts:** each component uses its own Elasticsearch account (`sentinel_logstash_writer`, `sentinel_ml_writer`, `sentinel_ueba_writer`, `sentinel_compliance`, `sentinel_dashboard_reader`, `sentinel_report_writer`); `elastic` is kept for admin scripts (Kibana provisioning, the Phase 7 harness, snapshots). `scripts\test_least_privilege.py` → **PASS** for all 6 accounts (none superuser; must-have / must-not-have privileges confirmed with `_has_privileges`), and the read-only dashboard account's write attempt returns **HTTP 403**. Verify after the switch: **`18 PASS / 2 WARN / 0 FAIL`**, dry run `30/14` (`phase7_e2e_20261206T152002Z_VERIFIED.json`). `PR.AA-05` / `A.8.5` evidence now names the audit identity (`sentinel_compliance`, not superuser); their status was already `Compliant` and did not change.
- **Measured latency** (`phase-7\src\measure_latency.py`, single Windows host, `latency_20261206T155029Z.json`, after L2):
  - Phase 3 API inference: median `433.8 ms` / p95 `757.6 ms` (n=20).
  - Flow → ES indexed: median `502.4 ms` / p95 `835.1 ms` (n=20); ES indexing overhead median `60.6 ms`.
  - Phase 4 30-session dry run: median `7,344 ms` incl. Python start-up (n=5, all `30/14`).
  - Dashboard live-refresh snapshot: median `5,890 ms` / p95 `7,814 ms`; cached `25.6 ms` (n=20).
  - `/health` **during** the 20 back-to-back refreshes: `217/217` returned `200`, median `19.2 ms`, p95 `60.5 ms`.
  - Earlier baseline before L2 (`latency_20261206T144504Z.json`): inference `510.9 ms`, flow → ES `586.3 ms`, refresh `7,008` / `13,086 ms`.
- **L1 – Per-analyst triage tokens:** `phase-6\src\analyst_auth.py` and `scripts\create_analyst_token.py`. Live check with a throwaway test analyst, revoked afterwards: no analysts `503`, no token `401`, wrong token `401`, valid token + short note `400`, valid token on a test-only alert id `200` (analyst taken from the token). Posture `66.2` before and after (pre-L5).
- **L2 – Non-blocking dashboard refresh:** a single-flight background refresher (`phase-6\src\snapshot_refresher.py`) with merged follow-up requests. `/health` never waits for a refresh. The Docker healthcheck is now timeout 10 s / retries 5. Verify straight after 20 refreshes: `18/2/0`.
- **L3 – Per-service env files:** `scripts\make_service_env.py` writes `phase-6\.env.dashboard` and `phase-5\.env.compliance` (own service account only; git-ignored; values never printed). The phase-1 folder is no longer mounted whole. A presence-only check in both containers found `ELASTIC_PASSWORD`, `KIBANA_*` and the other services' passwords absent, and no `.env`, `*.key` or `ca.p12` files. Compliance results were unchanged (`78.9%`, `17/11/1/0/1`, pre-L5). Remaining caveat: `http.p12` is still mounted read-only into `sentinel-compliance` for the `A.8.24` existence check.
- **L4 – Off-host snapshot copy:** `scripts\es_snapshot_offhost.ps1` makes an additive robocopy (no deletes at the destination) and then checks the SHA-256 of every file. `C:` and `D:` are partitions of the same NVMe disk, so the copy goes to OneDrive, which syncs off the machine. Result: `3117/3117` files, `328,926,725` bytes, `0` mismatches (`phase-7\reports\offhost_backup_20261206T161517Z.json`). The daily schedule is documented, but no scheduled task was created.
- **L5 – Web MFA (Authelia TOTP + Caddy, `mfa\`):** Caddy on `443` asks Authelia about every request (`forward_auth`); deny-by-default, `two_factor` for `soc.sentinel.lab` and `kibana.sentinel.lab`; proxy certificate from the project CA; Kibana `5601` and the dashboard `8080` now published on `127.0.0.1` only. Automated test `mfa\test_mfa.py` (throwaway user, deleted afterwards): `14/14` PASS — no session → login portal, wrong password `401`, password only → still denied, wrong TOTP `403`, password + TOTP → dashboard and Kibana served, loopback-only bindings confirmed (`reports\mfa_web_access_test_20261206T171213Z.json`). *Caveat:* local software on this PC can still use the loopback ports (break-glass path, also used by `verify_all_phases.ps1`).
- **L6a – Exporter parity study:** `phase-3\sentinel-ai-inference\parity\REPORT.md`. No live pcaps exist, so the original vs corrected CICIDS2017 CICFlowMeter extractions were compared on the same flows (`99,844` pairs; `32,438` with identical packet counts). After a fitted per-feature scale/unit adapter, `62/79` features still differ on the strict pairs (`69/79` overall), so the differences are algorithmic. `live_unit_adapter.py` stays off by default.
- **L6b – v5 leave-one-day-out candidate (research only, not deployed):** `phase-2\sentinel-ai-ml\runs\cicids_lodo_v5_candidate\REPORT.md`. 72 features (7 capture-specific ones dropped), per-day normalisation, threshold chosen on training days only. Held-out recall / FPR: Tuesday `0.07%` / `0.60%`, Wednesday `49.9%` / `1.91%`, Thursday `51.7%` / `13.1%`, Friday `29.6%` / `16.9%`, CICDDoS2019 Portmap `15.6%` / `34.5%`. On its own training-day validation split it reaches `99.98%` recall at `1%` FPR. **v5 is not better than v4**, which stays frozen; v4's documented figures are unchanged.
- **Unit tests & CI:** `70` offline unit tests in `tests\` on 2026-12-06 (MITRE mapping copies identical + key mappings, compliance evidence verification & precedence/capping, posture formula incl. unknown-pillar renormalisation, sensitivity, triage justification & audit log, analyst tokens incl. an HTTP test of the triage endpoint, single-flight refresh / `/health` during a slow refresh, per-service env generator, exporter-parity harness, MFA helpers incl. RFC 6238 TOTP vectors) — `Ran 70 tests … OK` locally; 2026-12-19: `236` tests OK (`6` skipped); latest run (2027-01-02): `351` tests OK (`16` skipped); `.github\workflows\ci.yml` runs them on push / pull request (Python 3.11).
- **Elasticsearch snapshots:** filesystem repository `sentinel_fs` (`path.repo`, bind-mounted `es-snapshots\`); snapshot `sentinel-20261206t150531z` = `SUCCESS`, `147` indices, `147/147` shards, `0` failures, `328.5 MB`; renamed-index restore test matched (`6 = 6` docs) and only the renamed copy was deleted. Repeat with `scripts\es_snapshot.ps1`.
- **Index health:** `147/147` `sentinel-*` indices green (live `_cat/indices`, 2026-12-06).

### Additions 2026-12-11 to 2026-12-13 (frozen models unchanged; numbers copied from the named files)
- **Explainability (SHAP).** Source: `phase-3\sentinel-ai-inference\reports\explanation_evaluation.json`.
  - `332` alerts explained (KernelSHAP), additivity error ≤ `5.6e-16`. Explain time: median `816.7 ms`, p95 `1,581 ms`.
  - Deletion test: removing the top-5 features drops the score by `0.898`, versus `0.188` for random-5; top-5 beats random in `99.7%` of alerts. Mean seed-stability Jaccard is `0.771`.
  - The reference is a protocol-matched benign median.
  - **Port-shortcut finding:** a port feature is top-1 in `62.7%` of listed top-1 entries (`205/327`). The model leans on port numbers, which is a validity limitation for unseen networks.
  - Live explanations are asynchronous (`70/70` done, `0` failed, `phase3_live_e2e_report.json`).
- **Real-time SOC alerting.** SSE stream plus a receiver push (`70` sent / `0` failed). The Phase 7 run shows `120` events sent and `0` dropped.
  - The email notifier is in dry-run (outbox + audit log), with a `300 s` heartbeat; healthchecks.io is not configured.
  - Measured delivery latency (`reports\sse_latency_20261213T145654Z.json`): `n=10` alerts, all by push; alert `@timestamp` → SSE client median `113 ms` (p95 `163 ms`); dashboard detection median `79 ms`. Single host.
- **Policy Compliance module.** This is separate from Phase 5. The sample policy has `18` rules: Pass `8` / Fail `6` / Manual `4` / Not evidenced `0`. Coverage is `77.8%` (12 Dec demo run of the fictional sample policy; archived 2026-12-16, see the 2026-12-16 additions).
  - The log-retention rule reads the live ILM policy.
  - A daily scheduled evidence task runs at 07:30.
- **Elasticsearch.** The cluster is green `233/233` after `auto_expand_replicas 0-1` on `5` Kibana system indices. ILM `sentinel-retention` (hot only, no delete) applies to new `sentinel-*` indices. The dashboard role gained `read_ilm`. Least-privilege test: `7/7` PASS (`phase-7\reports\es_green_20261212.json`).
- **SOAR-lite (dry-run only).** `6` playbooks; the demo produced `10` cases from `20` alerts. The workflow uses token-gated, audited transitions (`401`/`401`/`400` checks). No execution path exists: an AST test enforces this, and `0` firewall rules were created. Full suite: `137` tests OK.
- **Phase 2 v11 multi-split (research).**
  - Over 5 splits: `98.4 ± 0.4%` unseen-family detection at `0.99%` FPR.
  - Patator `88.9 ± 9.1%` (range `79.3–98.5%`); Botnet `87.2 ± 12.7%` (range `72.3–96.9%`).
  - Same-capture scope only; the cross-day and cross-dataset limits are unchanged.
- **Phase 4 external tests (research, dry-run).**
  - OTRF replay: `3/9` attack datasets detected; `20` alerts across `40` sessions, mostly unknown-user/login-hour false positives. There are no rules for LSASS access, 4698, 7045 or 4720.
  - CERT r4.2 test ROC AUC: frozen V3 transfer `0.400` [0.315, 0.503]; research day-level model `0.819` [0.794, 0.844]; week-level v2 `0.764` [0.736, 0.803], not better. Scenario 2 is `0/10` for these three.
  - CERT r4.2 v4 (2026-12-19, `phase-4/research/cert_r42_v4/REPORT.md`): after removing the generator artefact behind v3's `1.000`, a supervised model tested on held-out users and later months reaches ROC AUC `0.994` [0.987, 0.999], PR AUC `0.670` [0.460, 0.839], recall `82.1%` at `0.58%` FPR. It only finds scenarios it was trained on (scenario 2 left out of training: `0/10`). Like-for-like IsolationForest: `0.852`. Fourth look at the same test period, synthetic data, not deployed.
- **Java CICFlowMeter (official, Docker, offline).**
  - Units and names are fixed (`79/79`, microseconds).
  - Version-gap features are visible: Bwd bulk ×3, URG, Active times.
  - Same-flow parity with the CICIDS2017 training rows (v4, 2026-12-16; full Friday pcap from a public mirror, MD5 = CIC's official):
    - `41,224/41,956` training rows matched (`98.26%`); frozen v4 verdict agreement `100%`, recall `100%` vs `100%`.
    - Only `24/79` features match and the median score difference is `0.82`, so verdict agreement comes from the low threshold, not feature equality.
    - Full-day benign FPR `31.7%` (Java) vs `28.3%` (corrected CSV).
  - Same-packet parity with CIC's official CSV was measured on CSE-CIC-IDS2018 instead (v3, 2026-12-14; public bucket, CRC-32 verified).
    - `2,537` flows matched, `1,954` of them DoS.
    - Frozen v4 verdict agreement is `99.29%`; DoS recall is `100%` on both sides.
    - `57/78` features match on equal-packet pairs.
    - The gap is the TCP flag-count rule (0/1 in the official CSVs, counts in today's source) and subflow/active-idle logic, so live use needs a pinned older CIC release or a validated adapter.
  - Benign FPR in the first 22 min of Friday: `24.5%` (Java) vs `28.0%` (corrected CSV), a model limitation.
  - Not wired live (`phase-3\sentinel-ai-inference\parity\JAVA_CICFLOWMETER_REPORT.md`).

### Additions 2026-12-14 to 2026-12-16 (frozen models unchanged; batch dry-run still 30/14)
- **Insider UEBA on process command lines (Event 4688).** Source: `phase-4\research\live_session_20261216\REPORT.md`.
  - Signals: decoded malicious PowerShell, recon burst (≥ 3 kinds, T1033/T1082), UAC elevation of a shell (T1548.002); acting-account attribution.
  - 3-day false-positive check (`71,513` real 4688 events): PowerShell and recon rules fire only on the live test.
  - Live operator test: first session `1/4` behaviours caught; fresh re-test after the fix **`4/4`** (failed logons T1110, encoded PowerShell T1059.001, recon T1033, elevation T1548.002), both accounts HIGH.
  - Caveat: the operator account also carries older signals (IF anomaly, 4672 volume), and the recon threshold was met with no margin (3 kinds).
  - Automatic 10-minute scoring (`phase-4\src\live_insider_job.py`) with aligned hourly windows (idempotent document ids); late-indexed insider alerts now reach the live dashboard feed via `event.ingested`.
- **Lab test tooling (Phase 3).** pcap → official Java CICFlowMeter → adapter → frozen v4 scorer, per-attack results script, and a pktmon Wi-Fi → Ethernet converter (`41,431` packets: `4` junk flows before, `457` correct flows after). A 1-minute benign Wi-Fi capture alerted on `216/457` flows (known benign-FPR limit).
- **Exporter adapter v1:** the `subflow` rule lowers held-out benign FPR `30.3%` → `21.4%` at `100%` recall (`cicflowmeter_adapter_eval_friday.json`); opt-in, default off.
- **Policy tab:** demo evaluation archived; empty state until a real upload; demo policy only via a labelled "Load SAMPLE policy (demo)" button with SAMPLE / DEMO badges.
- **Planned at that time, now done:** lab attack test with a second device (21 December) and real e-mail alerts.

---

## 4. Honest Limitations & Future Work

1. **Network Feature Contract Gap:** the Python `cicflowmeter` exports duration in seconds instead of CICIDS2017's microseconds (a November audit counted `35/79` differing fields; its measurement file is not in this repository). The official Java CICFlowMeter, used for the live captures, differs from the training CSV in `55/79` features on the same flows. The L6a parity study shows that even two CICFlowMeter versions differ algorithmically (`62/79` features after a scale/unit adapter), so a unit fix alone is not enough. Future deployment should align on one audited C++/Rust/NFStream flow exporter trained end-to-end on real labeled enterprise captures.
2. **Domain Transfer Limits:** Models trained on synthetic/lab CICIDS flows do not automatically generalize to unseen zero-day families or external datasets without periodic campaign-independent retraining and probability calibration.
3. **Insider Auth-Only Fallback:** When running `--mode live-auth` with authentication logs only, missing database query and file download counts are imputed to normal means; connecting real database audit logs and EDR/DLP file telemetry will unlock full multi-signal UEBA.
4. **Private CA, server-side TLS only:** all four ELK hops now use TLS from one project CA (`elasticsearch-ca.pem`, no CRL). Beats uses server authentication only (no client certificates / mTLS), browsers warn until the CA is imported into Windows trusted roots, and Windows `curl.exe` needs `--ssl-revoke-best-effort --cacert`.
5. **Posture Constant Sensitivity:** *Current (2027-01-02):* a ±20% change in every posture constant moves the score within `90.3`–`91.5`, grade `A`; the most influential constant is `net_per_open_alert`. *Earlier (before the live-data scoring correction):* a ±20% change in posture constants moved the score within `69.3`–`74.8`. The grade stays `C`, but the risk label can flip between `HIGH` and `MODERATE` because the current `72.0` sits exactly on the boundary. *(Before L5: `63.4`–`68.9`, grade `C`/`D`.)*
6. **Hardening gaps closed on 2026-12-06 (with evidence):**
   - ~~Triage API not authenticated~~ → **CLOSED (L1):** per-analyst hashed tokens, fail-closed, every attempt audited (`tests\test_analyst_auth.py`; live `503/401/401/400/200` check recorded in `phase-6\reports\alert_triage_audit.jsonl`; verify after L1: `reports\history\phase7_e2e_20261206T154450Z_VERIFIED.json`).
   - ~~Dashboard misses its healthcheck during back-to-back refreshes~~ → **CLOSED (L2):** `217/217` `/health` = `200` during 20 refreshes (`reports\latency_20261206T155029Z.json`).
   - ~~Phase 5/6 containers mount the whole `phase-1` folder incl. `.env`~~ → **CLOSED (L3):** per-service env files; `ELASTIC_PASSWORD` absent in both containers (`reports\history\phase7_e2e_20261206T155801Z_VERIFIED.json`). *Residual:* `http.p12` is still mounted read-only into `sentinel-compliance`.
   - ~~No MFA (`PR.AA-03` `Non-compliant`, `-5.0` posture penalty)~~ → **PARTLY CLOSED (L5):** password + TOTP on web access to the dashboard and Kibana (`14/14` automated test). `PR.AA-03` is now `Partially compliant`; the remaining scope is listed under 8.
   - ~~Snapshots only on the same disk~~ → **CLOSED (L4):** SHA-256-verified copy in OneDrive (`reports\offhost_backup_20261206T161517Z.json`). *Residual:* it runs manually until the owner approves a scheduled task; the free OneDrive tier is 5 GB.
7. **Single-Node Elasticsearch Shards (CLOSED 2026-12-12, cluster green; backup scheduled 2026-12-19):** Historical multi-shard indices default to `number_of_replicas: 1` on a 1-node cluster (`yellow`/`red` status on legacy shards); adding a `replicas: 0` index template (and scheduling the now-scripted off-host snapshot copy) resolves `A.8.13` and cluster green state.
8. **Still open (honest):**
   - **MFA scope:** the ES API `9200` and the Phase 5 API `8002` (both reachable from this PC only since 2026-12-26), Windows logon and local loopback access to `5601` / `8080` are not behind MFA (why `PR.AA-03` is only `Partially compliant`).
   - **Unseen attacks and networks:** the live rule caught `5.6%` of the malware flows in the last zero-day round and the best new model `6.2%` (§0). v11j misses an unseen Botnet (`0/736`) and raises `6.91%` false alarms on CSE-CIC-IDS2018. Earlier models scored `0%` / `2.14%` on Friday and `0.0113%` on Portmap. The separately trained v5 leave-one-day-out candidate (L6b) lowers FPR but does not recover recall on unseen attack families (Tuesday `0.07%`, Friday `29.6%`), so it is not deployed.
   - **Live Python CICFlowMeter** was not re-measured; live captures now go through the official Java tool. *Update 2026-12-13:* the official Java CICFlowMeter now runs offline in Docker and removes the unit/naming issue. *Update 2026-12-16:* its same-flow parity with the 2017 training CSV was measured on the full Friday pcap: `98.26%` of training rows matched, verdicts agree `100%`, but only `24/79` features match. On CSE-CIC-IDS2018 packets it gives the same frozen v4 verdict as CIC's official CSV on `99.29%` of `2,537` flows, but the flag-count rule differs, so exact parity is not claimed (see §3 additions).
   - **Port-number shortcut (2026-12-11 SHAP finding):** the frozen v4 model often uses Destination/Source Port as its top reason, which may not transfer to other networks.
   - **Insider detection on external data (2026-12-12):** only `3/9` OTRF attack datasets were detected, and frozen V3 transfer to CERT r4.2 is no better than chance (AUC `0.400`, 95% CI `0.315–0.503`). Slow exfiltration (CERT scenario 2) was not detected by any model at that time; rules 2.3 and 2.4 (26 December) address it, so far only on synthetic data and one announced test. On the fresh CERT r5.2 users rules 2.4 caught only `4` of `30` scenario 2 insiders (`35` of `99` in total; `44` of `99` with rules 2.5), so slow exfiltration was mostly undetected by those rules. *Update 2027-01-02:* with rules 2.8 and 2.9 the live set caught `20/22` insiders on seven synthetic CERT releases, `6/6` of them in scenario 2; the limits are in §0. An offline rule with job-site visits plus USB use caught `23` of `30` on r5.2 (synthetic, partly fresh test, 27 December); it is not live, because this PC does not log web names.
   - **SOAR-lite is recommendation-only:** containment actions are never executed.
   - **Update to item 7 (2026-12-12):** the cluster is now green `233/233` (`es_green_20261212.json`). ILM retention has no delete phase, so data grows without limit until a delete phase is approved.
   - **Audit client IP:** inside Docker the triage audit log records the Docker gateway address, not the analyst's browser IP.
9. **Added 2026-12-19 (honest):**
   - **Posture jump `71.5` → `89.4` is partly a scoring correction:** replayed and synthetic data are no longer scored (`71.5` → `81.8` on the same data). The rest comes from live insider rules v2, justified closure of the test alerts and new backup/restore controls. The current value is in §0.
   - **Insider rules v2** were designed and tested on one PC (`83/163` → `1/148` false-alert user-hours from 9 December on, `154/290` → `33/247` over the whole period); they need testing on more hosts.
   - **Per-user block bootstrap** widens the SPEDIA F1 interval to `0.541`–`0.913` (only `11` users, `6` with malicious rows). The row-level interval `0.676`–`0.833` assumes independent rows and is too narrow.
   - **Gemini (Ask Sentinel / Investigate):** `46` questions, `45/46` correct before the fixes and `46/46` after them (not a blind test, reviewed by an AI assistant). On the free tier Google may use submitted prompts; names and IPs are masked, but event text leaves the PC. `SENTINEL_CHAT_PROVIDER=local` keeps everything on the PC.
   - **Local LLM (`qwen2.5:1.5b`, CPU):** `0%` unsupported IPs, IDs or numbers on `50` alerts, but a median of `31.7 s` per explanation.
   - **ICS/OT:** the frozen network model is not usable on Modbus/TCP traffic (`99.0%` false alerts at the deployed threshold), so industrial protocols are out of scope (`docs\CNI_ICS_SCOPE.md`).
   - **Vulnerability scan:** on 19 December `24` critical findings remained in third-party images (`0` in project-built images); the later scan is in §0.
10. **Done since, and future work:**
   - **Lab attack test:** done on 21 December; the results are in §0.
   - **Also done:** disk encryption, a minimum password length and real e-mail alerts. **Future work:** see the end of §0.

---

## 5. Self-Check & 5-Minute Viva Demo Walkthrough (How to Verify Yourself)

1. **One-Command Automated Check (Run anytime in PowerShell):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Wait ~1–4 minutes — it verifies all 5 Docker containers, TLS/auth, model hashes, live Phase 3 inference replay, Phase 4 UEBA, Phase 5 compliance, and Phase 6 dashboards, and opens/updates `phase-7\reports\phase7_evaluation_report.html`.
2. **Open the 4 Key Visual Pages in Chrome/Edge:**
   - **Unified SOC Dashboard (Phase 6):** `http://127.0.0.1:8080` *(click through the views in the side menu; the attack techniques are under Alerts and the PDF under Reports; the earlier page is at `/classic`; triage buttons ask for your analyst token from `scripts\create_analyst_token.py`)*
   - **Phase 5 Compliance Report:** `http://127.0.0.1:8002/report`
   - **Kibana Unified Executive Dashboard:** `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1` *(login `elastic` + `.env` password; import `elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning)*
   - **MFA demo:** open `https://soc.sentinel.lab` → redirected to Authelia → password → 6-digit code → dashboard. Re-run the evidence with `phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe mfa\test_mfa.py`.
   - **Phase 7 Verification Scorecard:** open `D:\Sentinel_AI_Project\phase-7\reports\phase7_evaluation_report.html`

---

## 6. Viva Defense Q&A Guide (Top 24 Questions)

1. **Why use a weighted hybrid (`RF 0.1 + XGB 0.1 + DNN 0.8`) instead of one model?**  
   Tree ensembles capture sharp feature thresholds while the scaled DNN learns smooth multi-feature correlations; validation-only soft-voting achieved `100%` dev attack recall within the `<= 5%` FPR cap (`4.40%`).
2. **Why does Phase 3 use CICIDS-contract replay instead of claiming live Wi-Fi detection is production-ready?**  
   The replay checks the data path with fixed rows, and v4 decides them. Live traffic is decided by the v11m combo on flows from the official Java CICFlowMeter, which still differs from the training CSV in `55/79` features. On the recorded lab test the combo raised `0.90%` false alarms and alerted in every attack step when it had the full history. On new malware families it caught only `5.6%` of the flows in the last zero-day round, so we do not call it production-ready.
3. **How do you prevent false alarms for high-activity roles like `db_admin` in Phase 4?**  
   `DualBaselineTransformer` scores each session against **both** the employee's own historical baseline (`z_user`) and their peer role baseline (`z_role`), so `95` DB queries is `none` for a `db_admin` yet triggers `high` for an `intern`.
4. **Why report Track A (`SPEDIA 2025`, F1 `0.7606`) separately from Track B (`Sentinel-AI V3`, F1 `0.9242`)?**  
   They are two separately trained models. SPEDIA shows that the method works on real, noisy SIEM/auditd exercise logs (`2.92%` FPR vs `17.77%` rules-only), while V3, the live model, validates all 10 roadmap features end-to-end with `0%` train-test leakage.
5. **Why does Phase 5 report BOTH Assessed Compliance and Conservative Readiness, and why did the score dip to `76.3%` and come back to `78.9%` (now `93.0%`)?**  
   Conservative Readiness counts any control without evidence as `0`, so it exposes missing auditor evidence. All manual rows (`20` then, `13` now) link to a SHA-256-verified evidence file (`100%` coverage), so both scores are equal (`93.0%` now; `81.6%` after L5 moved `PR.AA-03` to `Partially compliant` on automated test evidence). The per-hop `A.8.20` check first exposed plaintext Beats `5044` and Kibana `5601` (dip to `76.3%`); we then enabled CA-verified TLS on both hops, and the probe now confirms them with live TLS connections, so `A.8.20` is `Compliant` again on real evidence. Manual rows are self-attested by the team, and this is not an official certification.
6. **How is the ELK stack secured against unauthenticated access or snooping?**  
   Elasticsearch enforces HTTPS via `http.p12` + CA verification (`elasticsearch-ca.pem`, `verify=False` never used) and rejects unauthenticated requests (`HTTP 401`); Logstash → ES, Winlogbeat → Logstash (`5044`, `verification_mode: full`) and Kibana (`5601`, HTTPS only) are also TLS-encrypted with the same CA, while secrets stay inside `.env` (`.gitignore` protected).
7. **Why did `phase-2` use Python `3.9.13` everywhere?**  
   Preserves binary/pickle compatibility for `numpy==1.23.5`, `scikit-learn==1.6.1`, `tensorflow==2.10.1`, and `joblib==1.5.3` across Phases 2–7 without `numpy._core` serialization errors.
8. **How do Phases 1–7 fit into a real SOC workflow?**  
   Phase 1 ingests & stores telemetry → Phases 2/3 score network flows → Phase 4 detects behavioral insider risks → Phase 5 continuously verifies technical controls → Phase 6 presents executive posture + PDF/Kibana views → Phase 7 automates end-to-end health & integrity regression checks.
9. **Why not use the `elastic` superuser everywhere?**  
   Least privilege limits the damage if one component or its credential is compromised. Each service account has only the index privileges its code needs; we test this with `_has_privileges` and a real write attempt by the read-only dashboard account, which Elasticsearch rejects with `HTTP 403`.
10. **How fast is detection end to end?**  
   On our single workstation, a flow goes from the receiver through the API to an acknowledged Elasticsearch document in a median `502.4 ms` (p95 `835.1 ms`, n=20); model inference is `433.8 ms` of that (`latency_20261206T155029Z.json`). After batch scoring was added on 2026-12-19 (frozen models unchanged, same decisions on `60` test flows), the flow → ES median was `140`–`299 ms` in 11 verify runs and `477 ms` in the latest, slower run, and one API client went from `1.5` to `12.5` flows/s (`throughput_20261219T054150Z_before.json` / `…055003Z_after.json`). These are lab numbers for one laptop.
11. **How do you know the scoring logic is correct and stays correct?**  
   The offline unit tests in `tests\` (`70` on 2026-12-06, many more since) pin the compliance precedence rules, posture formula, sensitivity analysis, triage rules and MITRE mapping, and GitHub Actions runs them on every push; the live stack is checked separately by `verify_all_phases.ps1`.
12. **How would you recover from data loss?**  
   Elasticsearch snapshots of all `sentinel-*` indices go to a registered filesystem repository; the first snapshot succeeded for `147/147` shards and a restore to a renamed index reproduced the same document count. `scripts\es_snapshot_offhost.ps1` then copies the repository to OneDrive (our `C:` and `D:` are one physical disk) and checks every file by SHA-256: `3117/3117` matched. Since 2026-12-19 a daily scheduled job does the snapshot and the verified OneDrive copy (`159/159` shards, `3976/3976` files), and a weekly drill restores everything after an integrity check (`159/159` indices, `654,789` documents). Latest: `176/176` shards and `7,522/7,522` files on 2 January, and a drill with `168/168` indices on 27 December.
13. **Who can change an alert's triage status, and can someone fake a closure?**  
   Only a holder of a personal analyst token. The server stores just a salted PBKDF2 hash, compares tokens in constant time, and takes the analyst's name from the token, not from the request. A closure still needs a written justification of at least 10 characters, and every attempt, including rejected ones, is appended to the audit log. With no analysts configured, triage writes are refused.
14. **Do the dashboard containers hold the admin password?**  
   No. Each container gets only its own least-privilege account from a generated per-service env file. We checked inside both containers that `ELASTIC_PASSWORD` is absent and that no `.env` or private-key files are present, without printing any values. One residual remains: the ES HTTP keystore `http.p12` is mounted read-only into the compliance container for an evidence check.
15. **Is MFA in place?**  
   For web access, yes. Caddy on port `443` asks Authelia about every request to the dashboard and Kibana. The policy is deny-by-default and needs a password plus a TOTP code. Kibana, the dashboard, Elasticsearch and the Phase 5 API listen on `127.0.0.1` only. An automated test with a throwaway user passed `14/14`: no session is redirected, password-only is still denied, a wrong code gets `403`, and password + code is let through. We moved `PR.AA-03` only to `Partially compliant`, because the ES API, Windows logon, the Phase 5 API and local software on the host can still bypass the proxy. The local bypass is deliberate: it is our break-glass path. The posture penalty disappeared, and the score went from `66.2` to `72.0`. The risk label changed to `MODERATE` only because `72.0` sits exactly on the rule's boundary, so we present it as borderline.
16. **Did you try to fix the Phase 2 generalisation gap?**  
   We trained a separate v5 candidate with leave-one-day-out validation. It drops 7 capture-specific features (ports, header lengths, initial window sizes), normalises per day, and picks its threshold on training days only. On held-out days its FPR is much lower, but recall on attack families it never saw stays low (Tuesday `0.07%`, Wednesday `49.9%`, Thursday `51.7%`, Friday `29.6%`), even though it reaches `99.98%` on its own training-day validation. So it is not better than v4, and we did not deploy it. That gap is the generalisation limit, now measured instead of assumed.
17. **Can you fix the live CICFlowMeter mismatch with a unit converter?**  
   Only partly. We compared two CICFlowMeter extractions of the same CICIDS2017 flows. After fitting a per-feature scale/unit adapter, `62/79` features still differed, so the differences come from how the exporter computes features, not from units. The adapter therefore stays off by default, and the real fix is retraining on one audited exporter.
18. **Why did the overall score jump from `71.5` (C) to `89.4` (A)? Did you just change the formula?**  
   Partly, and we say so. Replayed CICIDS2017 flows and synthetic demo sessions used to cost points as if they were real attacks on this network; now they are shown but not scored, and every live alert counts. That correction alone gave `81.8` on the same data. The rest is real work: live insider rules v2 cut false alerts from `83/163` to `1/148` user-hours while still catching `5/5` test attacks, and daily verified backups, a restore drill and an asset register raised compliance from `79.8%` to `86.8%`. The score moves with open alerts: it was `86.2` on 26 December and `82.0` on 30 December, and it is `90.9` on 2 January 2027, with a ±20% sensitivity range of `90.3`–`91.5`.
19. **Does Ask Sentinel send your logs to Google?**  
   Only if a Gemini key is set. The model gets fixed read-only tools, user names and IPs are masked first, and counts are worded by our code, not the model. On the free tier Google may use the prompts, so `SENTINEL_CHAT_PROVIDER=local` keeps everything on the PC with Ollama. Alert explanations and the PDF report always run locally. On `46` questions the main answer was right in `45` before the fixes and in `46` after them; the second run is not blind.
20. **Your title says CNI. Does it protect industrial control systems?**  
   No. It protects the IT network and staff computers of a CNI organisation. We tested the frozen network model on public Modbus/TCP traffic: at the deployed threshold it raised false alerts on `99.0%` of normal flows, so industrial protocols need their own training data and are out of scope (`docs\CNI_ICS_SCOPE.md`). The dashboard also shows a separate Modbus detector, but only on a simulated plant, so it proves that the detector runs, not how accurate it is.
21. **How sure are you of the insider F1 of `0.7606`?**  
   Less sure than the usual interval suggests. Rows from one user are correlated, so we also resampled whole users (block bootstrap). With only `11` users the 95% interval is `0.541`–`0.913`, wider than the row-level `0.676`–`0.833`. We report both.
22. **Can the system detect zero-day malware?**  
   Only partly, and we measured it. We ran a study of 14 rounds with test recordings fixed in advance. The live rule caught `87.4%` of the flows of unseen botnets, but `50.3%` for banking trojans, `1.43%` for adware and miners, and `5.6%` in the last round. One new model reached `97.6%` in round 12, on families like those in its training data; on different families in round 14 it caught `6.2%`. We did not put it live, and we ended the network-only study there.
23. **What does `20/22` insiders mean?**  
   The live insider rules were run on seven synthetic CERT releases and caught `20` of `22` simulated insiders (95% interval `72` to `97%`) at `0.393%` false alarms per normal user-day. It was the second scoring, because the first had used event types our live log does not have. It is not a count of real insiders, and both Dropbox upload cases were missed.
24. **What do you do about malware that the network model misses?**  
   Since 2 January 2027 the PC also reports new programs without a valid signature that start with Windows or connect to the internet. These rules need no list of known malware. They only alert, they were tested only with our own harmless program, and their false alarms have not been counted yet, so we claim no detection rate.
