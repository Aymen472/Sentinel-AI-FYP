# Sentinel-AI Unified Project (`D:\Sentinel_AI_Project`)

**AI-Driven Threat Detection, Insider UEBA, Real-Time Inference & Automated Compliance Auditing Platform**  
*(Final Year Project — Phases 1 through 7 Consolidated & Live-Verified)*

---

## Current verified state (2027-01-02): read this first

*Every number below is copied from the named file. The sections further down are dated history; where a later number replaces an older one, this section wins. The frozen Phase 2 and Phase 4 models are unchanged (SHA-256 `7/7` match the pinned values) and `--mode batch --dry-run` is still `30` scored / `14` alerts. This is an academic prototype assessment, **not** an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.*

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
| Phase 4 live Windows rules v2 | false alerts from 9 December on: `83/163` → **`1/148`** normal user-hours; over the whole recorded period `154/290` → `33/247` (`13.4%`); `5/5` test-attack hours still caught; OTRF attack datasets `3/9` → `7/9`; live operator re-test `4/4`. Later rules (2.2 to 3.0) are described below | `phase-4\research\live_rules_v2\REPORT.md`, `phase-4\research\live_session_20261216\REPORT.md` |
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

### Still open (honest limitations)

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

## Change 2026-12-26: the "v11m combo" decides live network alerts (owner decision; v11j and v4 = second opinion)

- **What decides:** `SENTINEL_NETWORK_DECIDER=v11m_combo` (new default) in `phase-3\sentinel-ai-inference\app.py`, code
  in `combo_decider.py`. A flow is an alert when the **v11m** flow model OR the **beacon v2** repeated-contact model is
  above its threshold, OR its source host is **escalated** (rule E2 of zero-day round R3: at least 20 such alerts in
  30 min that are at least 30% of the host's flows; then for 2 h the host's flows above a low threshold are alerts too).
  Every document keeps `sentinel.decided_by` (`v11m_combo`, `v11j_fallback`, `v4_fallback`, `v4_replay`),
  `sentinel.escalated`, the combo details (`sentinel.combo`), the v11j score (`sentinel.v11_shadow`) and the v4 score
  (`sentinel.v4_second_opinion`). **Rollback:** `SENTINEL_NETWORK_DECIDER=v11j` (or `v4`) and restart Phase 3.
- **Thresholds (owner network):** `combo_site_calibration.json`, built by `parity\build_combo_calibration.py` from the
  owner's **train-half** benign flows (21 Dec lab, 23 Dec home; budgets v11m 1%, beacon v2 1%, low 20%), threshold per
  site and the higher of the two used. Held-out test half: lab 1.21% false alarms (0.72% without escalation), home 3.28%,
  lab steps A1, A2c, A3, A4, A5 caught.
- **Unseen-network results (zero-day round R3, `parity\ZERO_DAY_ROUNDS.md`; per-site calibration on each network):**
  botnet flows caught 87.4% (v11j: 49.9%), normal-capture false alarms 3.09% (v11j: 10.1%); 6 of 6 infected hosts caught,
  first alert after 0 to 13.6 min. **Limits:** NSIS bot only 10.8%; home network alone 6.1% false alarms (45 of 740 flows);
  the 87.4% counts every flow of an escalated host, so the host-level result (6/6) is the fairer summary; with the fixed
  owner thresholds used live (not per-site), the seen R2b/R3 CTU sets gave 44.6% / 80.3% botnet flows at 0.45% / 0.90%
  normal false alarms (`parity\combo_live_thresholds_on_seen_ctu.json`). These are research results on public
  captures, not a guarantee on other networks.
- **Live path checked (`parity\combo_live_check.py`):** 47,117 lab flows (07:50-08:39, steps A2c-A5) through the API:
  99.78% of decisions equal the offline combo, false alarms 0.90% live vs 0.89% offline, attack flows 98.2% live vs 98.3%.
  CICIDS2017 Friday first 3,000 flows (unseen day, all benign): 1.34% false alarms live and offline (39 of 2,910).
  Latency on this PC: single flow 159 ms median (v11j alone 95 ms); batches about 100 flows/s.
- **State:** beacon v2 windows and escalation are kept in memory (bounded: 2,000 hosts, 3,000 flows per channel); after a
  Phase 3 restart they start empty, so escalation needs fresh evidence. v11m's context features also need history:
  on the verify fixture (100 flows of history per attack step) the combo misses the A1 SYN scan (v11j caught 4/6 there);
  with the full capture before it, 5 of 6 A1 flows alert. A short scan in the first minutes after a restart can be missed. Live beacon features use the part of each fixed
  time bin seen so far (offline uses the whole bin); unit test `tests\test_combo_decider.py` shows they are equal at the
  last flow of each bin.

## Change 2026-12-23: v11j java5 decides live network alerts (user decision; frozen v4 unchanged)

- **Who decides:** `SENTINEL_NETWORK_DECIDER` in `phase-3\sentinel-ai-inference\app.py` (default `v11j`). Live flows: the
  v11j all-days bundle at the java5 threshold (0.331, set on Monday Java CICFlowMeter flows) decides; frozen v4 is stored
  next to it as `sentinel.v4_second_opinion`; every document has `sentinel.decided_by` (`v11j`, `v4_fallback` for flows
  v11 cannot score such as 0.0.0.0/DHCP, `v4_replay` for CICIDS replay/test rows, which still test the v4 contract path).
  **Rollback:** `SENTINEL_NETWORK_DECIDER=v4` and restart Phase 3.
- **Why (measured):** 21 Dec lab Wi-Fi test (`D:\lab_20261221`, re-scored by `parity\lab_rescore.py`): benign-baseline
  alert rate v4 **88.2%** vs v11j **4.0%** (n = 17,343). v11j caught 4 of the 5 attack steps that had attacker traffic
  (A1, A2c, A3, A5; A5 with the +299 s capture clock offset) and missed A4 (SMB wrong passwords), which the live insider
  rules caught. v4 also "caught" A4, but only because it flags nearly every flow.
- **Check:** `parity\decider_api_check.py`: 3,000 Friday Java flows through the API give the same decision as offline
  v11j on 3,000/3,000 (benign alert rate 0.15% vs v4 27.2% on the same rows); 3,000 lab flows 2,992/3,000 (the 9 DHCP
  flows fall back to v4).
- **Limits:** the java5 threshold comes from CICIDS2017 Monday, not this network: per-network calibration on a separate
  benign capture is advised. The v11 stream context expects flows in start order; a live exporter that writes flows when
  they end gives an approximate context. The live Python Wi-Fi exporter path was not measured with v11j.
- **First live capture with v11j deciding (2026-12-23, 25 min of the owner's normal use, home Wi-Fi, no attacks;
  `reports\live_capture_20261223.json`):** 1,767 Java flows through the live path. v11j alerted on **23 (1.30%, Wilson
  95% [0.87, 1.95])**; v4 would have alerted on 1,183 (66.95%). The 23: 10 DNS-over-TCP to the home router, 10 HTTPS
  server-to-PC reverse flows, 3 other. Packet review on 2026-12-26: 19 are ordinary traffic (router DNS, Anthropic,
  Bing); 2 lead to a real problem (services left by a VPN app relayed other people's traffic through this PC; now stopped
  and disabled); 2 are not explained and stay open. The model did not identify the relay, it flagged one short flow of it
  and a flow to the vendor's API; the review found the cause. Dashboard after the capture: Network AI
  Defense **74.6** (was 85.0: the -15 stale-capture penalty is gone, the 23 open alerts cost -25 at the cap), overall
  **87.4** (was 89.0). Steps: `scripts\live_capture_25min.ps1` (admin) -> `pcap_wifi_to_eth.py` -> `score_pcap_java.py`
  -> `post_java_flows_live.py`.

## Additions 2026-12-19 (frozen models unchanged)

- **Posture counts live data only** (`phase-6\src\aggregator.py`, tests `phase-6\tests\test_posture.py`). Replayed CICIDS2017 flows and the 30 synthetic `EMP_` sessions stay in the feed with their label but no longer cost points; every live alert counts, not only the ones that fit in the feed. A live capture older than 7 days costs 15 points. Result on the same data: Network `73.1` to `85.0`, Insider `37.0` to `66.5`, posture `71.5` (C, HIGH) to `81.8` (B, MODERATE). **This is a scoring correction, not a better detector.**
- **Live insider rules v2** (`phase-4\src\live_rules.py`, report `phase-4\research\live_rules_v2\REPORT.md`): own-user baseline plus attack rules around the frozen model. On this PC's stored hours from 9 Dec, false alerts went from `83/163` to `1/148` normal user-hours with `5/5` test-attack hours still caught; OTRF attack datasets with a specific rule alert went from `3/9` to `7/9`. One PC, and the rules were designed on this data. Refresh the baseline with `phase-4\src\build_live_baseline.py`.
- **Live insider rules 2.2, data theft (2026-12-23)** (`phase-4\src\data_theft_signals.py`, report `phase-4\research\data_theft_v1\REPORT.md`): mass reads of protected folders (Event 4663), bulk copies to USB, and upload or packing commands. In one announced live test with `30` fake files on this PC, the copy (risk `100`, high) and a local upload (`65`, medium) alerted and a `5`-file control stayed quiet; the real alert came `6 min 51 s` after the copy. `0` extra alerts on `430,012` stored commands. Needs `scripts\enable_data_theft_audit.ps1` (administrator). **USB is untested on hardware, fewer than `20` files per hour is missed, and the file and USB rules have no false-alarm history yet.**
- **Live insider rules 2.3, slow data theft (2026-12-26)** (`phase-4\src\slow_theft.py`, report `phase-4\research\slow_theft_v1\REPORT.md`): files are also counted per day (`40` read, `15` to USB) and per `7` days (`60`, `25`), and each user is compared with their own past days and weeks. In one announced live test `45` fake files, `15` per hour, raised a medium alert `347 s` after the last read. **On synthetic CERT r4.2 the slow USB rules are weak: `2` of `70` insiders caught at about `2.4%` false alarms per user-day. This PC has almost no real file activity, so `0` false alarms here prove little.**
- **Live insider rules 2.4, new USB behaviour (2026-12-26)** (`phase-4\src\usb_behaviour.py`, same report): USB use is compared with the user's own past (unusual hour with few earlier USB days, or twice the own weekly rate) instead of a file count. On synthetic CERT r4.2, held-back half of the users: `29` of `35` insiders caught at `0.36%` false alarms per user-day (volume rules: `1` of `35` at `2.40%`). **Not a fresh test: earlier studies here used the same users, and the rules fit the published scenarios. Scenario 3 is missed, scenario 2 is caught after a median of `41` days. On a fresh set (CERT r5.2, `99` insiders) the same rules caught only `35` of `99`, scenario 2 only `4` of `30`, at `0.28%`. Live it needs `10` active days to `5` weeks of history and is untested with a real USB drive.**
- **Live insider rules 2.5, USB on another person's PC (2026-12-26)** (`phase-4\src\usb_visitor.py`, report `phase-4\research\usb_change_v1\REPORT.md`): an account that hardly ever signs in on a PC uses a USB drive there, or the owner's account signs in at an odd hour right after that visitor left. Limits were frozen on CERT r4.2, then CERT r5.2 was scored once: scenario 3 from `0` to `9` of `10`; rules 2.4 and 2.5 together `44` of `99` insiders (95% interval `35` to `54%`) at `0.29%` false alarms per user-day. A third rule for scenario 2 (`4` to `11` of `30`) failed its fixed condition and is not live. **Synthetic data, and scenario 3 follows one script. This PC has one user account, so neither rule can fire here today. If several PCs each judged alone, false alarms would be `0.98%`, over the `0.5%` budget. The published SHA-256 of the whole r5.2 archive was checked on 27 December and matches.**
- **Insider web and mail signs, research only, not live (2026-12-27)** (report with thesis table: `phase-4\research\web_mail_v1\REPORT.md`): new job sites followed by USB use, and mail with attachments from another person's PC. Limits were frozen on CERT r4.2, then r5.2 was scored once: scenario 2 from `4` to `24` of `30`, scenario 4 from `2` to `30` of `30`, all rules together `92` of `99` insiders (95% interval `86` to `97%`) at `0.32%` false alarms per user-day; live rules 2.5 alone stay at `44` of `99`. **Synthetic data and only a partly fresh test. The mail rule has no false alarms by construction of the simulator, so its real rate is unknown. This PC logs neither web names nor mail; the DNS design is prepared but switched off.**
- **File rules tested on real file use, no change live (2026-12-28)** (report with thesis table: `phase-4\research\real_file_use_v1\REPORT.md`): on CLUE-LDS, the real cloud-storage log of one organisation, the live file rules alert on `17.0%` of normal user-days (95% interval `12.5` to `22.9%`, held-back half, `144` accounts; `29.2%` on the other half) against a target of `0.5%`. None of `1,152` tested settings reached the target, so the file limits stay as they are. **The file rules suit a small, rarely used confidential folder, not a general file share. Cloud storage is not a Windows protected folder, normal use is assumed, and the thefts in the test are simulated.**
- **Live insider rules 2.6, bait files and read-then-send (2026-12-28)** (`phase-4\src\bait_files.py`, report `phase-4\research\bait_chain_v1\REPORT.md`): one read of a decoy file, or `3` protected files read and then sent, packed or copied to USB, gives a high alert. In one announced live test on this PC a bait file alerted after `597 s` and a read-then-send chain after `272 s`; `3` normal files stayed quiet. The decoy names are only in the git-ignored `phase-4\config\bait_files.local.json`; make, rotate or remove them with `phase-4\src\bait_files_admin.py`. **The false-alarm rate in daily use is not known yet, the USB half is untested on hardware, and a listing program that opens files also triggers the bait.**
- **Live insider rules 2.7, browser uploads (2026-12-28)** (`phase-4\src\upload_programs.py`, report `phase-4\research\upload_programs_v1\REPORT.md`): one read of a protected file by a browser, messenger, mail or cloud sync program gives an alert: high for types the program cannot display (docx, xlsx, zip), medium for types it can (pdf, pictures, text). In one announced live test on this PC an uploaded docx alerted high after `208 s`, a pdf that was only viewed alerted medium, and a normal program, a folder listing and a download into the folder stayed quiet. **Windows logs a view and an upload the same way, only Chrome was tested, and the false-alarm rate in daily use is not known.**
- **Live insider rules 2.8 and 2.9 (2027-01-02) and new-program alerts, rules 3.0 (2027-01-02):** see *Changes from 26 December 2026 to 2 January 2027* at the top.

## Additions 2026-12-14 to 2026-12-16 (frozen models unchanged)

*Numbers are copied from the named files. Phase 2 / Phase 4 model hashes re-checked; `--mode batch --dry-run` is still `30` scored / `14` alerts.*

- **Insider UEBA reads Windows process command lines (Phase 4)** (`phase-4\src\windows_cmdline_signals.py`, report `phase-4\research\live_session_20261216\REPORT.md`).
  - New Event 4688 signals in `--mode live-windows`: malicious PowerShell (the `-EncodedCommand` payload is decoded and checked for attack signatures), a recon burst (≥ `3` kinds of whoami/net/systeminfo/ipconfig/nltest/quser, MITRE T1033/T1082) and UAC elevation of a shell (T1548.002). Events are attributed to the acting account.
  - False-positive check on `71,513` real 4688 events (3 days): the PowerShell and recon rules fire only on the live test. Encoding alone is not counted, because this PC's own automation launches ~`570` encoded PowerShell commands in 3 days.
  - **Live test (operator at the keyboard):** first session caught `1/4` behaviours; after the fix a fresh re-test (12:58–13:03 UTC) caught **`4/4`**: 5 failed logons (`sentinel_test` HIGH, T1110), encoded PowerShell (T1059.001), recon (T1033), UAC elevation (T1548.002); operator account HIGH.
  - **Automatic scoring:** `phase-4\src\live_insider_job.py` scores aligned clock-hour windows every 10 min (one document per user and hour, so re-runs overwrite instead of duplicating; lock file; log `phase-4\logs\live_insider_job.log`). Register with `scripts\register_live_insider_task.ps1`, remove with `Unregister-ScheduledTask -TaskName "Sentinel-AI Live Insider Scoring" -Confirm:$false`.
  - **Other scheduled tasks (no administrator rights):** `scripts\register_network_ai_task.ps1` keeps the network AI and the flow receiver running after sign-in (not the live capture). `scripts\register_rule_check_task.ps1` runs the compliance check daily at 13:30, after waiting until the database has loaded. `scripts\windows_patch_check.ps1` lists missing Windows updates and outdated programs by hand and changes nothing. All three are based on scripts of our group member (Umair1103/Sentinel-AI, commit b0b8500).
  - **Late alerts reach the live feed:** insider documents carry `event.ingested`; the dashboard watcher matches `@timestamp` OR `event.ingested` and dedupes by index/_id.
- **Lab tooling for live network tests (Phase 3)**: `score_pcap_java.py` (pcap → official Java CICFlowMeter → adapter → frozen v4), `lab_results.py` (per-attack detection, time to first alert, baseline FPR), `pcap_wifi_to_eth.py` (Windows `pktmon` Wi-Fi captures are raw 802.11 frames: `41,431` packets gave `4` junk flows before conversion, `457` correct flows after). Runbook: `docs\LAB_ATTACK_TEST_RUNBOOK.md`.
  - Honest result of a 1-minute home Wi-Fi browsing test: `216/457` flows alerted, the known benign-FPR limitation of the frozen model.
- **Exporter adapter v1** (`phase-3\sentinel-ai-inference\cicflowmeter_adapter.py`, `parity\cicflowmeter_adapter_eval_friday.json`): rules fitted on Friday Bot pairs, evaluated on held-out PortScan/DDoS + afternoon benign. The `subflow` rule lowers held-out benign FPR from `30.3%` to `21.4%` with recall `100%`; the flag 0/1 rule made it worse and was rejected. Opt-in only (`SENTINEL_CFM_ADAPTER`), default off.
- **Organisation Policy tab cleaned up:** the earlier demo evaluation (fictional "Sentinel Lab" policy) was archived; the tab is empty until a real policy is uploaded. A clearly labelled **Load SAMPLE policy (demo)** button loads the demo, and its rules and results carry a "SAMPLE / DEMO — not your organisation's policy" badge. Results are shown only for the active policy.
- **Planned at that time, now done:** lab attack test with a second device (21 December) and real e-mail alerts.

## Additions 2026-12-11 to 2026-12-13 (research + SOC features; frozen models unchanged)

*Every number below is copied from the named report file. The frozen Phase 2 / Phase 4 models were not modified (hashes re-checked). Phase 5 scores were not changed by this work. Nothing here is an official certification.*

- **Per-alert SHAP explanations (Phase 3).** Files: `phase-3\sentinel-ai-inference\explain_hybrid.py` and `reports\explanation_evaluation.json`.
  - Offline evaluation covered `332` alerts (KernelSHAP), with additivity error ≤ `5.6e-16`. Median explain time is `816.7 ms` (p95 `1,581 ms`).
  - Removing the top-5 features lowers the attack score by `0.898` on average, against `0.188` for 5 random features; top-5 beats random in `99.7%` of alerts. Top-5 overlap between two seeds (Jaccard) averages `0.771`.
  - The reference is a protocol-matched benign median (`explain_reference.json`, `20,000` benign dev rows).
  - **Shortcut finding:** with this reference, a port feature (Destination/Source Port) is the top-1 reason in `205/327` listed top-1 entries (`62.7%`); with a global reference it is `0`. This shows the frozen v4 model leans on port numbers, so it is reported as a limitation, not hidden.
  - Live path: explanations run **asynchronously** after the alert is indexed (`phase3_live_e2e_report.json`: `70/70` done, `0` failed).
- **Real-time SOC alerting (Phase 6).** Server-Sent Events alert stream plus a push path from the Phase 3 receiver (`phase3_live_e2e_report.json`: dashboard push `70` sent, `0` failed). The Phase 7 run shows `120` events sent and `0` dropped.
  - Email notifier runs in **dry-run**: `.eml` files go to `phase-6\reports\outbox\` and are audited in `notifications_audit.jsonl`. A heartbeat runs every `300 s`; healthchecks.io is not configured yet. Setup guide: `docs\ALERTING_SETUP_GUIDE.md`.
  - **Measured delivery latency** (`phase-7\reports\sse_latency_20261213T145654Z.json`, `phase-7\src\measure_sse_latency.py`, 2026-12-13): `n=10` replay alerts, all arrived by **push**. From the alert `@timestamp` (set by the Phase 3 receiver) to an SSE client on loopback `8080`, the median is **`113 ms`** (p95 `163 ms`). Detection inside the dashboard takes median `79 ms` (p95 `119 ms`). Single host; the Docker VM clock can be slightly offset.
- **Organisation Policy Compliance module** (`policy-module\`). This is separate from the Phase 5 score. The sample policy `sample_policy_sentinel_lab.docx` has `18` rules: **Pass `8` / Fail `6` / Manual `4` / Not evidenced `0`**. Evidence coverage is `77.8%`, and the pass rate of evidenced rules is `57.1%` (12 Dec demo run; archived 2026-12-16 to `D:\Sentinel_AI_Project_backups\policy-sample-20261216\`, see above).
  - The log-retention rule reads the **live ILM policy** (Pass / Fail / Not evidenced).
  - A daily Windows scheduled task, "Sentinel-AI Policy Evidence" (07:30, current user, limited rights), refreshes `windows_policy.json`.
- **Elasticsearch green + retention** (`phase-7\reports\es_green_20261212.json`). Cluster went from `yellow` (`5` unassigned replica shards of Kibana system indices) to **green `233/233`**, by setting `auto_expand_replicas 0-1` on those `5` indices.
  - ILM policy `sentinel-retention` has a hot phase only and **no delete**. It applies to new `sentinel-*` indices through a template; existing indices were not attached.
  - The dashboard role gained the cluster privilege `read_ilm`. Least-privilege test: `7` PASS / `0` FAIL; dashboard write is still `403`.
- **SOAR-lite (Phase 6, dry-run only)** (`phase-6\config\playbooks.json`, `phase-6\src\playbooks.py`, `reports\soar_lite_demo_20261212.json`).
  - `6` declarative playbooks. Auto-cases are deduplicated per source|entity|threat type within `30` min, with read-only ES enrichment.
  - The workflow open → investigating → containment approved → closed needs an analyst token, and every attempt is audited.
  - The demo produced `10` cases from `20` alerts. API checks: no token `401`, bad token `401`, short note `400`.
  - **No code path executes a command.** Containment produces only command and rollback text, and an AST test (`tests\test_soar_lite.py`) enforces this. Firewall check after approval: `0` "Sentinel-AI*" rules exist. Full test suite: `137` OK.
- **Phase 2 v11 multi-split study** (research; `phase-2\sentinel-ai-ml\runs\generalisation_v11_multisplit\`).
  - Across 5 row splits, the mean-fused hybrid detects **`98.4 ± 0.4%`** of unseen-family attack rows at `0.99%` benign FPR (`99.6 ± 0.2%` at 5% FPR).
  - **Per-family results are less stable.** Patator is `88.9 ± 9.1%` (range `79.3–98.5%`) and Botnet `87.2 ± 12.7%` (range `72.3–96.9%`), so the worst split is quoted together with the mean.
  - Same network and capture only. The cross-day and cross-dataset limits (Friday, Portmap, UNSW-NB15) are **not** addressed.
- **Phase 4 insider: external tests** (research, dry-run; `phase-4\research\`).
  - **OTRF Security-Datasets replay** through the unchanged live-Windows path: `9` datasets, `40` sessions, `20` alerts.
  - **`3/9`** attack datasets were clearly detected (mimikatz logonpasswords, Empire psexec, WMIC add-user backdoor). Most other alerts were driven by unknown users and login hour, so they are likely false positives.
  - Missed: LSASS dump via comsvcs, SAM copy via esentutl, RDP Task Manager LSASS dump, and scheduled-task creation. There are no rules for Sysmon 10 on LSASS, 4698, 7045 or 4720.
  - **CERT r4.2** (CMU, CC BY 4.0, checksum-verified; protocol frozen before data). Test-period ROC AUC:
    - frozen V3 transfer **`0.400`** [0.315, 0.503]
    - day-level research IsolationForest **`0.819`** [0.794, 0.844]
    - week-level v2 with sequence features **`0.764`** [0.736, 0.803], **not better**
    - v4 supervised model, held-out users and later months, generator artefact removed: **`0.994`** [0.987, 0.999], PR AUC `0.670` [0.460, 0.839], recall `82.1%` at `0.58%` FPR (`phase-4\research\cert_r42_v4\REPORT.md`)
    - v4 IsolationForest (same model type as the `0.819` one): **`0.852`** [0.818, 0.885], recall only `2.4%`
  - v3's AUC of `1.000` was a dataset artefact (constant daily web-visit counts) and is not used as a result.
  - v4 supervised learns from labels and finds **known** insider patterns in new people. With slow-exfiltration insiders (scenario 2) left out of training it catches `0/10` of them. Fourth look at the same test period, CERT is synthetic, not deployed.
- **Official Java CICFlowMeter in Docker** (`phase-3\sentinel-ai-inference\parity\JAVA_CICFLOWMETER_REPORT.md`). Built from the official source at pinned commit `98a5eba`, offline only.
  - It removes the unit/naming problem: `79/79` names map, and time is in microseconds.
  - It differs from the 2017 extractor version on some features.
  - On local GeNIS pcaps it disagrees with the team Python extractor on `20/79` features (strict pairs).
  - **Same-flow parity with the CICIDS2017 training rows was measured on the full Friday pcap (2026-12-16, v4).**
    - Data: the full `Friday-WorkingHours.pcap` from a public mirror; MD5 matches CIC's official checksum.
    - `41,224` of `41,956` training rows matched (`98.26%`: PortScan, DDoS, Bot). Frozen v4 verdicts agree on **`100%`**; recall `100%` on both sides.
    - But only `24/79` features match and the median score difference is `0.82`: the verdicts agree because attack scores stay above the low threshold, not because the features are equal.
    - Full-day benign FPR: `31.7%` (Java) vs `28.3%` (corrected CSV), a model limitation.
  - **Same-packet parity with CIC's official CSV, including attacks, was measured on CSE-CIC-IDS2018 (2026-12-14, v3).**
    - Data: the attacked web server's pcap, fetched from CIC's public bucket, CRC-32 verified.
    - Result: `2,537` matched flows, of which `1,954` DoS GoldenEye/Slowloris. Frozen v4 verdicts agree on **`99.29%`** of them; DoS recall is `100%` on both sides.
    - `57/78` features match on equal-packet pairs.
    - The remaining gap is a changed TCP flag-count rule (official CSVs are 0/1, today's source counts flags), plus subflow and active/idle logic.
  - In the first 22 min of Friday, benign FPR with the frozen v4 is `24.5%` on Java features and `28.0%` on the corrected CSV. That is a model limitation, not the extractor.
  - **Not wired live; the Phase 3 live WARN stays.**

## Verified results history (2026-12-06; superseded where the current state above differs)

*(Source: `phase-7\reports\history\phase7_e2e_20261206T171528Z_VERIFIED.json` — latest run, after TLS on all hops, least-privilege service accounts, the L1–L4 hardening (analyst tokens, non-blocking refresh, per-service env files, off-host snapshot copy), L5 web MFA and the L6 research studies, `phase-5\reports\compliance_summary.json`, `phase-6\reports\executive_summary.json`)*

- **`verify_all_phases.ps1`:** `VERIFIED (FYP READY)` — **`18 PASS` | `2 WARN` | `0 FAIL`**. Frozen-model SHA-256 hashes **`7/7`** match the pinned values (`6` Phase 2 artifacts + Phase 4 `insider_model_bundle.pkl`). Phase 4 dry run unchanged: `30` scored / `14` alerts. Elasticsearch: **`147/147`** `sentinel-*` indices green (live `_cat/indices`, 2026-12-06).
- **Phase 5 Compliance (`30` controls, `29` applicable):** Overall **`86.8%`** — NIST CSF 2.0 **`86.2%`**, ISO/IEC 27001:2022 **`88.2%`**. Status counts: `Compliant 20`, `Partially compliant 9`, `Non-compliant 0`, `Not applicable 1`, `Insufficient evidence 0`. Band: `STRONG POSTURE (Prototype Assessment)`. *Update 2026-12-19:* daily Elasticsearch backup with a SHA-256 verified OneDrive copy, a pre-restore integrity check, a weekly restore drill and an asset register moved `ID.AM-01`, `PR.DS-11`, `RC.RP-03`, `RC.RP-05` and `A.8.13` to `Compliant` (readiness `79.8%` to `86.8%`). The scoring formula and weights did not change. These five are now read by automated probes from evidence files and drop back to `Partially compliant` when that evidence gets old or a job fails. *Update 2026-12-14:* eight NIST rows were aligned with the official CSF 2.0 Subcategory text (`phase-5\docs\standards\README.md`); RS.CO-02 (stakeholder notification) and RC.RP-03 (backup integrity before restore) became `Partially compliant`, so readiness fell from `81.6%` to `79.8%`.
  - **`PR.AA-03` (MFA) is `Partially compliant`, not `Compliant`:** web access to the dashboard and Kibana now needs password + TOTP (L5, automated test `14/14` PASS), but the ES API `9200`, Windows logon, the Phase 5 API `8002` and local loopback access are not behind MFA. *History:* before L5 it was the only `Non-compliant` control (overall `78.9%`, NIST `77.5%`).
  - **`A.8.20` is `Compliant`:** all 4 ELK hops are TLS-encrypted (see *Transport security* below). The Beats and Kibana hops count only when a live CA-verified TLS connection succeeds. *History:* earlier the same day the new per-hop probe marked `A.8.20` `Partially compliant` (overall `76.3%`, ISO `73.5%`) because Beats `5044` and Kibana `5601` were still plaintext; enabling TLS on both hops brought it back to `78.9%` (before L5).
  - **Evidence integrity:** `17/17` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by an automated probe. Manual rows are self-attested by the FYP team, not a third-party audit. This is **not** an official NIST or ISO certification.
- **Phase 6 Security Posture (before the 2026-12-19 scoring correction above):** **`71.5/100`, Grade `C`**, risk `HIGH` = raw `71.5` − `0` penalties (no `Non-compliant` controls left). **Operational Health: `100.0/100`**. Pillars: Platform `100.0`, Network `73.1`, Insider `37.0`, Compliance `79.8`.
  - **The risk label is borderline:** the rule is `HIGH` when open high-severity insider alerts exist and the score is `< 72`; at `72.0` the label was `MODERATE`; after the NIST alignment (2026-12-14) the score is `71.5`, so it is `HIGH` again. No rule was changed.
  - **Sensitivity (±20% on every constant):** score range `69.3`–`74.8`, grade `C` throughout; across that range the risk label can be either `HIGH` or `MODERATE`. Most influential constants: `ins_high_cap`, `w_insider`.
  - *History:* `66.2`, Grade `C`, risk `HIGH` (raw `71.2` − `5.0` MFA penalty) before L5; `65.4` while `A.8.20` was partial.
  - **Triage integrity:** every triage write needs a personal analyst token (`X-Sentinel-Token`); the analyst name is taken from the token, not typed. Closing an alert also needs a justification of at least `10` characters (`HTTP 400` otherwise). Every attempt — success, `400`, `401`, `503` — is appended to `alert_triage_audit.jsonl` with analyst, client IP and result; unjustified closures do not reduce the score. With no analyst configured, triage writes are refused (fail-closed).
  - **Unknown pillars:** if Elasticsearch is unreachable, unknown pillars are excluded (not scored as zero) and `score_completeness_pct` is shown.
- **MITRE ATT&CK tagging:** analyst-defined mapping (`sentinel-attack-map-1.0`), **not vendor-validated**. `130` network alert documents + `21/21` insider alerts tagged, `14` techniques across `10` tactics.
  - Network: `T1499.002`, `T1498`, `T1110.001`, `T1190`, `T1046` (direct); `T1071.001`, `T1204.002` (approximate).
  - Insider: `T1078` (approximate), `T1213`, `T1005`, `T1048`, `T1021`, `T1110`, `T1059.001`.
  - New dashboard tab: **MITRE ATT&CK** on `http://127.0.0.1:8080`.

### What changed
1. **Evidence-verified manual compliance** — each of the `20` manual rows now points to an evidence file whose SHA-256 is recorded and checked.
2. **Honest `A.8.20` TLS probe** — checks TLS separately for each hop (ES HTTPS, Logstash → ES, Winlogbeat → Logstash Beats `5044`, Kibana `5601`) instead of a single file-wide string match; Beats and Kibana are confirmed by live CA-verified TLS connections.
3. **Triage justification guard + audit log** — analyst name + justification required to close alerts; append-only `alert_triage_audit.jsonl`.
4. **Posture sensitivity + unknown-pillar handling** — ±20% sensitivity range reported; unavailable pillars excluded with a completeness percentage.
5. **MITRE ATT&CK tagging** — network and insider alerts tagged with technique/tactic IDs and shown in a new dashboard tab.
6. **TLS on Beats `5044` and Kibana `5601`** — the last two plaintext hops are now encrypted with the project CA (see below).
7. **Per-analyst triage tokens (L1)** — replaces the optional shared token (see *Analyst triage tokens* below).
8. **Non-blocking dashboard refresh (L2)** — `/health` stays responsive while live data is refreshed (see *Measured end-to-end latency*).
9. **Per-service env files (L3)** — the dashboard and compliance containers no longer see the full `phase-1\Sentinel AI\.env` (see *Least-privilege service accounts*).
10. **Off-host snapshot copy (L4)** — ES snapshots copied to OneDrive with a SHA-256 check of every file (see *Elasticsearch snapshots*).
11. **Web MFA gateway (L5)** — password + TOTP in front of the dashboard and Kibana (see *Web MFA* below).
12. **Research studies (L6)** — exporter-parity measurement and a leave-one-day-out v5 candidate; neither is deployed (see *Research studies* below).

### Analyst triage tokens (dashboard `8080`)

- Create your token once (it is printed **once** and never stored in plaintext):
  ```powershell
  cd D:\Sentinel_AI_Project
  .\phase-6\.venv-phase6\Scripts\python.exe scripts\create_analyst_token.py --name "Your Name"
  ```
  `--list` shows analysts (no secrets) and `--revoke <token_id>` disables one. Changes take effect immediately; no container restart is needed.
- Storage: `phase-6\config\analysts.json` holds only a per-token salt and a PBKDF2-HMAC-SHA256 hash (120,000 iterations). The file is git-ignored and mounted read-only into `sentinel-dashboard`. Token checks use a constant-time compare, and an unknown token costs the same work as a real one.
- The dashboard asks for the token on the first triage action and keeps it in the browser tab's `sessionStorage` only. Read-only `GET` endpoints need no token.
- Live check (2026-12-06, throwaway test analyst, revoked afterwards): no analysts `503`, no token `401`, wrong token `401`, valid token + short note `400`, valid token + good note on a test-only alert id (`TEST-L1-VERIFY-not-a-real-alert`) `200` with the analyst name taken from the token; posture `66.2` before and after (pre-L5). Unit tests: `tests\test_analyst_auth.py`.
- Known limit: inside Docker the client IP in the audit log is the Docker gateway (e.g. `172.18.0.1`), not the real browser address.

### Web MFA (L5): Authelia TOTP + Caddy (`mfa\`)

- `https://soc.sentinel.lab` (dashboard) and `https://kibana.sentinel.lab` (Kibana, whose own login still applies) are served by `sentinel-mfa-proxy` (Caddy, port `443`).
  - Caddy asks `sentinel-authelia` about every request (`forward_auth`).
  - Authelia's policy is deny-by-default, with `two_factor` (password + TOTP) for both sites.
  - The proxy certificate is signed by the existing project CA.
- Kibana `5601` and the dashboard `8080` are now published on **`127.0.0.1` only**, so other machines can reach them only through the proxy.
- **Bypass / break-glass caveat:** software running *on this PC* can still use `https://localhost:5601` and `http://127.0.0.1:8080` directly. This is deliberate (break-glass, and `verify_all_phases.ps1`), and it is why `PR.AA-03` is only `Partially compliant`.
- **Automated evidence (`mfa\test_mfa.py`): `14/14` PASS (2026-12-06).** The test uses a throwaway user, which is deleted afterwards.
  - No session → redirected to the login portal.
  - Wrong password → `401`.
  - Password only → still denied.
  - Wrong TOTP → `403`.
  - Password + TOTP → dashboard and Kibana served.
  - `5601` and `8080` bound to loopback.
  - Evidence: `phase-5\docs\evidence\PR.AA-03_mfa_web_access_test.json`.
- **One-time owner steps** (see `mfa\README.md`):
  1. Run `mfa\add_hosts_entries.ps1` as Administrator.
  2. Run `mfa\manage_users.py add` (prompts for the password; only an argon2id hash is stored).
  3. Enrol an authenticator app on first login.
- Secrets, certificates, Authelia data and the user database are git-ignored.
- Adding or removing a user restarts Authelia, because file watching does not work through Windows bind mounts.

### Research studies (L6, not deployed)

- **Exporter parity (`phase-3\sentinel-ai-inference\parity\`):**
  - No live pcaps exist, so the study compared the original CICIDS2017 CICFlowMeter extraction with the corrected one on the same flows.
  - Pairs: `99,844` matched (`32,438` with identical packet counts).
  - Even for the strict pairs, `62/79` features still differ after a fitted per-feature scale/unit adapter (`69/79` for all pairs).
  - So the differences are **algorithmic** (how the exporter computes features), not units or scale.
  - `live_unit_adapter.py` stays off by default. The Phase 3 WARN (`35/79`) is unchanged, because the live Wi-Fi exporter was not re-measured.
- **v5 leave-one-day-out candidate (`phase-2\sentinel-ai-ml\runs\cicids_lodo_v5_candidate\REPORT.md`):**
  - 72 features (7 capture-specific ones dropped), per-day normalisation, threshold chosen on training days only.

    | Held-out day | Recall | FPR |
    |---|---:|---:|
    | Tuesday | `0.07%` | `0.60%` |
    | Wednesday | `49.9%` | `1.91%` |
    | Thursday | `51.7%` | `13.1%` |
    | Friday | `29.6%` | `16.9%` |
    | CICDDoS2019 Portmap | `15.6%` | `34.5%` |

  - On its own training-day validation split it reaches `99.98%` recall at `1%` FPR. The gap to the held-out days is the generalisation limit, measured.
  - **v5 is not better than v4**, so it is not deployed and v4 stays frozen.
  - v4 scored on the same corrected-extraction rows gets about `100%` recall at about `28–32%` FPR. That reflects extractor shift, not unseen-day skill.
  - v4's dev figures (`99.26%` / `4.40%` FPR) are unchanged. The Friday `0%` / `2.14%` and Portmap `0.0113%` results belong to earlier models, not to v4.
- **v10 unseen-attack-family study (`phase-2\sentinel-ai-ml\runs\generalisation_v10\PHASE2_VERSION_SUMMARY.md`):**
  - Question: does the Hybrid catch an attack family it never saw in training? Each CICIDS2017 family is held out in turn; thresholds come from benign validation flows only.
  - Path from v6 to v10: de-duplication fixed a split leak, then connection-context and destination-side features were added, and finally the scores of two Hybrids were averaged.
  - v10 at `1%` FPR: PortScan `96.9%`, Botnet `96.9%`, Patator `79.3%`, DoS / DDoS / WebAttack `100%`. Pooled unseen recall is `98.2%` at `0.99%` FPR, and `97.8%` when the attack is spread over many source IPs.
  - Limitations (measured): results vary by several points between data splits; most CICIDS attacks target a few hosts; and a CICIDS-trained model flags `46.2%` of UNSW-NB15 normal traffic.
  - **Not deployed.** Phase 3 does not compute the per-host context features live yet, so the frozen v4 stays in production.

### Transport security (all 4 ELK hops)

| Hop | Encryption | How it is verified |
|---|---|---|
| Clients → Elasticsearch `9200` | HTTPS (`http.p12`) | `verify=<elasticsearch-ca.pem>`; unauthenticated calls get `401` |
| Logstash → Elasticsearch | TLS (`ssl_enabled => true`, CA pinned) | Logstash output config + live ES ingest |
| Winlogbeat → Logstash Beats `5044` | TLS, `ssl.verification_mode: full` | Live CA-verified TLS handshake in the Phase 5 probe; `winlogbeat test output` |
| Browser / scripts → Kibana `5601` | HTTPS only (plain HTTP no longer served) | CA-verified `GET /api/status` in Phases 5–7 and the Kibana healthcheck (`--cacert`, no `-k`) |

- One project CA signs every server certificate. Certificates live under `phase-1\Sentinel AI\elasticsearch\config\certs\`: `elasticsearch\` (ES), `logstash\` (`logstash.crt` / `logstash.key` + CA copy) and `kibana\` (`kibana.crt` / `kibana.key` + `elasticsearch-ca.pem`). Keys and certificates are git-ignored; never share or commit them.
- `phase-1\Sentinel AI\enable_beats_tls.ps1` (run in an **Administrator** PowerShell) recreates Logstash with the TLS Beats input, restarts the Winlogbeat service and retries `winlogbeat test output` until the handshake succeeds. Both Winlogbeat configs (`winlogbeat.yml` for the service, `winlogbeat-standard.yml` for the non-admin fallback in `start_live_cni_agent.ps1`) use TLS.
- Limits: server-side TLS only (no Beats client certificates / mTLS), and the private CA has no CRL.
- **Kibana is now `https://localhost:5601`.** Import `elasticsearch-ca.pem` into the Windows *Trusted Root Certification Authorities* store to avoid the browser warning. For command-line checks on Windows use `curl.exe --ssl-revoke-best-effort --cacert "phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem" https://localhost:5601/api/status` (Schannel cannot check revocation for a CA without a CRL; chain and hostname are still verified).

---

### Least-privilege service accounts (Elasticsearch RBAC)

Each component authenticates with its own account instead of the `elastic` superuser. Roles are derived from the ES calls each component actually makes and are created by `scripts\es_least_privilege.py` (run once; it generates random passwords and stores them **only** in `phase-1\Sentinel AI\.env`; variable names are listed in `.env.example`).

| Account / role | Used by | Privileges |
|---|---|---|
| `sentinel_logstash_writer` | Logstash output | `index`/`create_index` on `sentinel-auth-*`, `sentinel-windows-*`; cluster `monitor`, `manage_index_templates` |
| `sentinel_ml_writer` | Phase 3 receiver + replay test | write/read/`maintenance` (refresh) on `sentinel-ml-alerts*` |
| `sentinel_ueba_writer` | Phase 4 `run_elk_pipeline.py` | read `sentinel-auth-*`, `sentinel-windows-*`; write `sentinel-insider-alerts*`; cluster `monitor` |
| `sentinel_compliance` | Phase 5 audit + container | read the 4 data indices; write `sentinel-compliance-*`; cluster `monitor` |
| `sentinel_dashboard_reader` | Phase 6 dashboard / aggregator | **read-only** on `sentinel-*`; cluster `monitor` |
| `sentinel_report_writer` | Phase 6 `generate_executive_report.py --push-es` | read `sentinel-*`; write only `sentinel-executive-reports*` |
| `kibana_system` | Kibana | built-in |
| `elastic` | admin scripts only (Kibana provisioning, Phase 7 verify harness, snapshots) | superuser |

- `scripts\test_least_privilege.py` checks every account with `_security/user/_has_privileges` (must-have and must-not-have privileges) and makes one real write attempt as the dashboard account, which must get **HTTP 403**. Latest result: **PASS** for all 6 accounts, dashboard write `403`, read `200` (`phase-7\reports\least_privilege_check.json`).
- The Phase 5 access-control evidence (`PR.AA-05`, `A.8.5`) now records the audit's own identity: `sentinel_compliance`, not superuser. Those controls were already `Compliant`; their status did not change.
- If the account variables are missing from `.env`, components fall back to `elastic` so a fresh clone still runs.
- **Per-service env files (containers):** `scripts\make_service_env.py` writes `phase-6\.env.dashboard` (only `SENTINEL_DASHBOARD_ES_*`) and `phase-5\.env.compliance` (only `SENTINEL_COMPLIANCE_ES_*`) from the main `.env`. It prints variable names only, never values, and always filters out `ELASTIC_PASSWORD`, `KIBANA_SYSTEM_PASSWORD` and `KIBANA_ENCRYPTION_KEY`. Both files are git-ignored. Re-run it after rotating a service password, then recreate the two containers.
- The phase-1 folder is no longer mounted whole. `sentinel-dashboard` mounts only the public CA `.pem`. `sentinel-compliance` mounts only the six files its evidence checks read: phase-1 `docker-compose.yml`, `.gitignore`, `elasticsearch.yml`, CA `.pem`, `http.p12` and `logstash.conf`. A presence-only check inside both containers (values never printed) found `ELASTIC_PASSWORD`, `KIBANA_*` and the other services' passwords absent and no `.env`, `*.key` or `ca.p12` files; compliance results were unchanged (`78.9%`, status counts `17/11/1/0/1`, pre-L5). Unit tests: `tests\test_service_env.py`.
- **Remaining caveat:** `http.p12` (the ES HTTP keystore) is still mounted read-only into `sentinel-compliance`, because the `A.8.24` check verifies that it exists.

### Measured end-to-end latency (`phase-7\src\measure_latency.py`)

Single Windows 11 workstation, Docker Desktop ELK `9.5.2` (`phase-7\reports\latency_20261206T155029Z.json`, measured after the L2 non-blocking refresh):

| Metric | n | Median | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| Phase 3 API inference per flow | 20 | `433.8 ms` | `757.6 ms` | `326.2 ms` | `800.8 ms` |
| Flow → ES indexed (receiver → API → ES ack) | 20 | `502.4 ms` | `835.1 ms` | `369.7 ms` | `910.4 ms` |
| ES indexing overhead (e2e − inference) | 20 | `60.6 ms` | `99.0 ms` | `43.5 ms` | `109.6 ms` |
| Phase 4 batch dry run (30 sessions, incl. Python start) | 5 | `7,344 ms` | `9,267 ms` | `5,862 ms` | `9,267 ms` |
| Phase 6 snapshot with live refresh | 20 | `5,890 ms` | `7,814 ms` | `4,232 ms` | `8,612 ms` |
| Phase 6 cached snapshot | 20 | `25.6 ms` | `36.5 ms` | `15.4 ms` | `55.9 ms` |
| Phase 6 `/health` **during** the 20 refreshes | 217 | `19.2 ms` | `60.5 ms` | `8.2 ms` | `215.5 ms` |

- Docs become searchable within the 1 s index refresh interval after the ES ack.
- **Non-blocking refresh (L2):** refreshes run one at a time in a background thread (`phase-6\src\snapshot_refresher.py`), and requests that arrive during a refresh share a single follow-up run. `/health` only reads the cached snapshot. `?refresh=1` waits up to 75 s and otherwise returns the cached snapshot flagged `refreshing: true`.
- Result: during 20 back-to-back refreshes, `217/217` `/health` probes returned `200`, `20/20` refreshes completed within the wait budget, and `verify_all_phases.ps1` run straight afterwards gave `18/2/0`. The Docker healthcheck is now timeout `10 s`, retries `5`, start period `30 s`. The earlier "4/5 healthy during back-to-back refreshes" limit is closed.
- Earlier baseline before L2 (`latency_20261206T144504Z.json`): live refresh median `7,008 ms` / p95 `13,086 ms`. Unit tests: `tests\test_snapshot_refresher.py`.

### Unit tests & CI

- `tests\` — 351 offline unit tests on 2027-01-02, up from 236 on 2026-12-19 and 70 on 2026-12-06 (no ES / Docker / network). The 2026-12-06 set covers: MITRE mapping (the 3 copies are byte-identical; key mappings; label variants), compliance `verify_evidence_ref` + precedence/capping + scores, `compute_posture` (incl. unknown-pillar renormalisation), `posture_sensitivity`, triage justification and the append-only audit log, analyst tokens incl. an HTTP test of the triage endpoint (`test_analyst_auth.py`), single-flight refresh and `/health` during a slow refresh (`test_snapshot_refresher.py`), the per-service env generator (`test_service_env.py`), the exporter-parity harness (`test_exporter_parity.py`) and the MFA helpers (RFC 6238 TOTP vectors, user file never empty or plaintext, penalty text) (`test_mfa_tools.py`).
- Run locally without installing anything: `.\phase-6\.venv-phase6\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"` (2026-12-06: `Ran 70 tests … OK`; 2026-12-19: `Ran 236 tests … OK (skipped=6)`; latest, 2027-01-02: `351` tests run file by file, all OK, `16` skipped in `test_backup_evidence.py` and `test_governance_evidence.py`; `test_cni_client.py` needs pytest). With pytest: `python -m pytest tests -v`.
- `.github\workflows\ci.yml` runs the suite with Python 3.11 on every push / pull request.

### Elasticsearch snapshots (backup)

- Filesystem repository `sentinel_fs` (`path.repo`), bind-mounted from `phase-1\Sentinel AI\es-snapshots\` (git-ignored; contains index data).
- `powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\es_snapshot.ps1"` snapshots all `sentinel-*` indices and checks the status API; `-TestRestore` restores one index under a renamed `restored-check-*` name, compares counts and deletes only that copy (live indices are never restored over).
- First snapshot `sentinel-20261206t150531z`: `SUCCESS`, `147` indices, `147/147` shards, `0` failures, `328.5 MB`; renamed restore test `6 = 6` docs (`phase-7\reports\es_snapshot_sentinel-20261206t150531z.json`). 
- **Off-host copy (L4):** `powershell -ExecutionPolicy Bypass -File scripts\es_snapshot_offhost.ps1 [-Destination <path>]` copies `es-snapshots\` additively (robocopy `/E`; no `/MIR` or `/PURGE`, so nothing is deleted at the destination). It then compares the SHA-256 of every file and writes a manifest JSON.
  - Destination choice: a drive on a different physical disk first, then the OneDrive folder. On this PC `C:` and `D:` are two partitions of the **same NVMe disk**, so the script uses OneDrive (`%USERPROFILE%\OneDrive\Sentinel-AI-Backups\es-snapshots`), which the OneDrive client syncs off the machine.
  - First run (2026-12-06): `3117/3117` files verified, `328,926,725` bytes, `0` mismatches, `0` missing (`phase-7\reports\offhost_backup_20261206T161517Z.json`).
  - Limits: the free OneDrive tier is 5 GB, and the local OneDrive folder sits on `C:` (about 10 GB free). No scheduled task is created; the `schtasks` command for a daily run is in the script header and needs the owner's approval.
- The Elasticsearch compose healthcheck now verifies TLS with `--cacert` instead of `-k`; it takes effect the next time the Elasticsearch container is recreated.

## 1. Unified Folder Structure

```text
D:\Sentinel_AI_Project\
├── README.md                          # Unified startup, ports, environments & Kibana guide
├── phase-1\
│   └── Sentinel AI\                   # ELK Stack 9.5.2 (Docker Compose, TLS certs, .env, elasticsearch\data)
├── phase-2\
│   └── sentinel-ai-ml\                # CICIDS datasets, trained RF/XGBoost/DNN hybrid + multiclass models & .venv-team
├── phase-3\
│   ├── PHASE_3_TEAM_HANDOVER.md
│   └── sentinel-ai-inference\         # Real-time inference API (8000), Flow Receiver (8001), E2E replay test
├── phase-4\
│   ├── PHASE_4_GUIDE.md
│   ├── PHASE_4_TEAM_HANDOVER.md
│   ├── insider_threat.ipynb
│   ├── src\                           # UEBA V3 (Dual Baselines + Isolation Forest), SPEDIA benchmark, ELK push
│   └── .venv-phase4\                  # Python 3.9.13 environment
├── phase-5\
│   ├── PHASE_5_TEAM_HANDOVER.md
│   ├── compliance_audit.ipynb
│   ├── Dockerfile & docker-compose.yml# Compliance microservice container (port 8002)
│   ├── src\                           # Evidence collector, NIST CSF 2.0 + ISO 27001:2022 engine, API server
│   └── .venv-phase5\                  # Python 3.9.13 environment
├── phase-6\
│   ├── PHASE_6_TEAM_HANDOVER.md
│   ├── Dockerfile & docker-compose.yml# Unified Web Dashboard container (port 8080)
│   ├── src\                           # Multi-phase aggregator, 3-page PDF/HTML/MD generator, Kibana provisioner
│   ├── reports\                       # executive_security_report.{pdf,html,md}, charts PNG, summary JSON
│   └── .venv-phase6\                  # Python 3.9.13 environment
├── phase-7\
│   ├── FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md
│   ├── src\run_e2e_evaluation.py      # Complete 7-module automated verification & benchmark harness
│   └── reports\                       # phase7_evaluation_report.{html,pdf}, charts PNG, evaluation JSON
├── db-monitor\                        # Demo: made-up citizen database in PostgreSQL + access monitor (not scored)
├── endpoints\                         # Packages for other Linux / Windows computers (not yet installed on one)
├── mfa\                               # Caddy + Authelia login gateway
├── policy-module\                     # Organisation policy compliance module
├── scripts\                           # Backup, Sysmon, scheduled tasks, tokens and other helpers
├── tests\                             # Offline unit tests
├── verify_all_phases.ps1              # One-command full 7-phase live health & regression check
└── docs\                              # Roadmap docs, team guides, handover zips (phase-4-share.zip, phase-5-share.zip)
```

> [!NOTE]
> The earlier `C:` copies (`Desktop\phase-3`, `Desktop\phase-4`, `Desktop\phase-5`, `Downloads\Sentinel_AI project`) remain untouched as backups unless you choose to remove them to free `C:` disk space.

---

## 2. Python Environments (All 64-bit Python `3.9.13`)

All ML and ELK modules pin compatible **Python 3.9.13** libraries (`numpy==1.23.5`, `pandas==2.3.3`, `scikit-learn==1.6.1`, `joblib==1.5.3`) so `.pkl` artifacts load cleanly without `numpy._core` mismatches:

The Phase 5 and Phase 6 **Docker images** use a pinned `python:3.12-slim` base since 2026-12-19 (security updates). They do not load any `.pkl` model, so the local 3.9.13 environments stay as they are.

| Phase(s) | Environment Path | Key Packages |
|---|---|---|
| **Phase 2 & Phase 3** | `D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe` | `tensorflow==2.10.1`, `xgboost==2.1.4`, `scikit-learn==1.6.1`, `numpy==1.23.5` |
| **Phase 4** | `D:\Sentinel_AI_Project\phase-4\.venv-phase4\Scripts\python.exe` | `scikit-learn==1.6.1`, `pandas==2.3.3`, `matplotlib==3.9.4`, `requests==2.32.5` |
| **Phase 5** | `D:\Sentinel_AI_Project\phase-5\.venv-phase5\Scripts\python.exe` | `pandas==2.3.3`, `PyYAML==6.0.2`, `matplotlib==3.9.4`, `requests==2.32.5` |
| **Phase 6** | `D:\Sentinel_AI_Project\phase-6\.venv-phase6\Scripts\python.exe` | `numpy==1.23.5`, `pandas==2.3.3`, `matplotlib==3.9.4`, `requests==2.32.5` |

---

## 3. Service & Port Map

| Service | Phase | Port | URL / Endpoint | Verification / Notes |
|---|---|---|---|---|
| **Elasticsearch** | Phase 1 | `9200` | `https://127.0.0.1:9200` | Verified HTTPS via `elasticsearch-ca.pem` (SAN: `127.0.0.1`, `elasticsearch` — **not** `localhost`) |
| **Logstash** | Phase 1 | `5044` | Beats (TLS) + `/logs/auth.log` | Ships auth & system logs to ES; Winlogbeat connects over CA-verified TLS |
| **Kibana** | Phase 1 | `5601` (loopback) | `https://localhost:5601` · remote: `https://kibana.sentinel.lab` | HTTPS only; bound to `127.0.0.1`; remote access via the MFA proxy; login user `elastic` + password in `phase-1\Sentinel AI\.env` |
| **ML Inference API** | Phase 3 | `8000` | `http://127.0.0.1:8000/health` | `POST /predict`, `POST /predict/batch` (flows waiting together are scored in one model call) |
| **Live Flow Receiver** | Phase 3 | `8001` | `http://127.0.0.1:8001/health` | `POST /flow` (one) or `POST /flows` (up to 1000) → inference API → `sentinel-ml-alerts` |
| **Compliance Audit API** | Phase 5 | `8002` | `http://127.0.0.1:8002/health` | `/audit/latest`, `POST /audit/run`, `/report` (`sentinel-compliance` container) |
| **Unified SOC Dashboard** | Phase 6 | `8080` (loopback) | `http://127.0.0.1:8080` · remote: `https://soc.sentinel.lab` | Multi-phase UI (earlier page at `/classic`), `/api/snapshot`, `/report/pdf`, `/report/html` (`sentinel-dashboard` container) |
| **Demo citizen database** | demo | `55432` (loopback) | `127.0.0.1:55432` | PostgreSQL with made-up people; `db-monitor\README.md` |
| **MFA proxy + Authelia** | L5 | `443` | `https://auth.sentinel.lab` | Caddy `forward_auth` → Authelia (password + TOTP); `mfa\docker-compose.yml` |

---

## 4. Exact Startup Order (Windows PowerShell)

1. **Start Docker Desktop** and wait until the Docker engine is ready.

2. **Phase 1 — Start ELK Stack (Wait 3–5 minutes until all 3 containers are `(healthy)`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
   docker compose up -d
   docker ps --format "table {{.Names}}\t{{.Status}}"
   ```

3. **Phase 2 & Phase 3 — Run Standalone E2E Replay Test (or Start Live Services):**
   ```powershell
   $Py3 = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
   & $Py3 "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\replay_e2e_test.py" --standalone --count 20
   ```
   *(To leave Phase 3 ports `8000` + `8001` running live: `cd "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference"; .\start_phase3.ps1`)*

4. **Phase 4 — Verify / Push UEBA Insider Alerts:**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-4"
   .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode health
   # Optional push:
   # .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch
   # .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode live-auth --hours 168
   ```

5. **Phase 5 — Run Compliance Audit + Start Container (`port 8002`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-5"
   .\.venv-phase5\Scripts\python.exe .\src\run_compliance_audit.py --push-es
   ..\phase-6\.venv-phase6\Scripts\python.exe ..\scripts\make_service_env.py   # writes .env.compliance / .env.dashboard (names only printed)
   docker compose up -d --build
   Invoke-RestMethod http://127.0.0.1:8002/health
   ```
   Open **http://127.0.0.1:8002/report** for the HTML compliance dashboard.

6. **Phase 6 — Unified Dashboard & Automated Executive Report (`port 8080`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-6"
   .\.venv-phase6\Scripts\python.exe .\src\generate_executive_report.py --push-es
   .\.venv-phase6\Scripts\python.exe .\src\provision_kibana_dashboard.py
   docker compose up -d --build
   Invoke-RestMethod http://127.0.0.1:8080/health
   # Once per analyst, to enable alert triage (token printed once):
   .\.venv-phase6\Scripts\python.exe ..\scripts\create_analyst_token.py --name "Your Name"
   ```
   Open **http://127.0.0.1:8080** (Unified Dashboard), **http://127.0.0.1:8080/report/pdf** (3-page PDF), or **https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1** (Kibana Unified Dashboard).

7. **Phase 7 — Complete 7-Module E2E Verification (`verify_all_phases.ps1`):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Verifies all 5 Docker containers, TLS/auth/secret hygiene, SHA-256 model integrity, live Phase 3 replay, Phase 4 UEBA, Phase 5 compliance, Phase 6 dashboards, and live CNI workstation connectivity, generating `phase-7\reports\phase7_evaluation_report.html` and `.pdf`.

8. **Live CNI Host Monitoring (`start_live_cni_agent.ps1` — Winlogbeat 9.5.2 + Phase 4 Live Windows UEBA):**
   ```powershell
   # Standard PowerShell (System + Application + Windows PowerShell channels):
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\start_live_cni_agent.ps1" -Once

   # Run continuously (updates UEBA + Dashboard every 30s; run in Administrator PowerShell to also include Security 4624/4625 logons):
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\start_live_cni_agent.ps1"
   ```

---

## 5. Kibana Data Views (`https://localhost:5601`)

Sign in as `elastic` (password stored locally in `phase-1\Sentinel AI\.env` — **never share or commit `.env` or TLS keys**):

- `sentinel-auth-*` (`@timestamp`) — Phase 1 authentication events
- `sentinel-windows-*` (`@timestamp`) — Windows events from Winlogbeat
- `sentinel-sysmon-*` (`@timestamp`) — Sysmon process, connection, startup and DNS events, since 2027-01-02
- `sentinel-db-alerts` and `sentinel-db-access-*` (`@timestamp`) — citizen database demo only
- `sentinel-ml-alerts` (`@timestamp`) — Phase 3 network intrusion predictions
- `sentinel-insider-alerts` (`@timestamp`) — Phase 4 UEBA insider alerts *(use **Last 90 days** for sample batch)*
- `sentinel-compliance-controls` (`@timestamp`) & `sentinel-compliance-summary` (`@timestamp`) — Phase 5 compliance posture

---

## 6. Clean Shutdown (IMPORTANT)

> [!CAUTION]
> **NEVER run `docker compose down -v`!** Using `-v` or deleting `phase-1\Sentinel AI\elasticsearch\data` destroys indexed alert history.

Always stop cleanly without `-v`:
```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\stop_live_cni_agent.ps1"
cd "D:\Sentinel_AI_Project\mfa"; docker compose down
cd "D:\Sentinel_AI_Project\phase-6"; docker compose down
cd "D:\Sentinel_AI_Project\phase-5"; docker compose down
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"; docker compose down
```
