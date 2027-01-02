# Zero-day rounds: pre-registration and ledger

Rule (owner, 26 Dec 2026): rounds continue until, on UNSEEN data, botnet recall is above 95% AND false alarms are below
5%. The owner's own network must also stay below 5% false alarms and keep catching lab steps A1-A5.

Rules for every round:
- Each round has its own final test recording, fixed and committed here BEFORE any design or training for the round.
- Nothing is tuned on that recording, and its scores are not looked at before the end of the round.
- After the round the recording counts as "seen", and later rounds may use it for training or design.
- Each round needs a new idea. After two rounds in a row with no gain on the unseen set, stop and report.
- Amendment 2026-12-26 (owner: no compromise on zero-day work): the stop rule is replaced. After a no-gain round the
  result is reported honestly and the next round moves to a genuinely different idea class (for example a per-host
  sequence model, TLS/SNI features, a per-host anomaly model, multi-dataset training on now-seen sets, or a live
  learning period). The test rules do not change: a new pre-registered unseen set per round, no tuning on the test,
  flows and hosts reported separately, owner FPR < 5% with A1-A5 caught. A live switch needs a gain on both and a report
  first. The R5 pre-registration text below (written before this amendment) still says the study stops; that line is
  superseded, nothing else in it changes.
- The live decider (v11j) is switched only after a report to the coordinator, and only if the new model is better on
  both the owner's network and the unseen set.

## Ledger

| Round | Final test set | Committed before training | Result on the final set |
|---|---|---|---|
| R1 (25 Dec) | CSE-CIC-IDS2018 Friday-02-03 Bot day, 14 hosts | no (chosen in the same session; nothing tuned on it) | v11j 99.5% C2 flows / 6.9% FPR; v11u 99.6% / 11.9%; beacon v1 0% / 6.9%. Not met. Now SEEN. |
| R2 (26 Dec) | CTU-13 scenarios 5, 7, 11 (below) | yes (bd0d394) | INVALID test: the captures are truncated to packet headers (about 51 of 857 bytes per packet kept), so every payload-byte feature is 0 in all flows. No model result; not counted as a no-gain round. Now SEEN. |
| R2b (26 Dec) | full CTU-13 bot pcaps (scenarios 1, 6, 8) + CTU-Normal-20/24/26 (below) | yes (835b01d) | Not met. v11j 27.2% bot flows / 0.38% FPR (fixed). Best within 5% FPR: v11u+beacon v2, per-site, 47.2% / 2.58% (owner 2.90%, A1-A5); v11m+beacon v2, per-site, 47.2% / 2.49% (owner 3.43%). All 3 infected hosts are flagged by every candidate. Gain over R1's best on an unseen set: yes (recall +20 points at <5% FPR). Now SEEN. |
| R3 (26 Dec) | CTU-13 bot pcaps scenarios 2, 3, 12, 13 + CTU-Normal-23/28 (below) | yes (bea12b7) | Not met. v11m+beacon v2, per-site, with host escalation: 87.4% bot flows / 3.09% Normal FPR (owner 3.84%, A1-A5); without escalation 52.2% / 3.09%. 6/6 infected hosts caught, first alert within 0-14 min. Gain over R2b: yes. Now SEEN. |
| R4 (26 Dec) | Stratosphere malware 303/306/313/320/322/323 + CTU-Normal-25/27/29 (below) | yes (91921fc) | Not met; new idea (E3, DNS evidence) FAILED: 54.4% malware flows but 26.7% Normal FPR and owner 10.1%. E2 (live combo rule) on this unseen set: 50.3% malware flows / 1.36% Normal FPR (owner 3.84%, A1-A5), 6/6 hosts but first alert after 85 min (CCleaner) and 48 h (Trickster). No gain over R3 with an allowed FPR: first no-gain round. Now SEEN. |
| R5 (26-27 Dec) | Stratosphere malware 339/345/347/349/350/351 + CTU-Normal-7/21/33 (below) | yes (6be46df; SHA-256 ddb3f1c; host-check fix 0eb8e3f) | Not met; new idea (E5, hidden-channel evidence) FAILED: 1.53% malware flows vs 1.43% for E2, and owner lab FPR 7.9% (E2 3.8%). E2 (live combo rule) on this unseen set: only 1.43% malware flows at 4.44% Normal FPR; 6/6 hosts flagged but first alert after 4-56 h on 4 of 6. Adware, P2P adware and coin miners are almost not seen. Second no-gain round; under the 26 Dec amendment the study goes on with a different idea class. Now SEEN. |
| R6 (28 Dec) | Stratosphere malware 352/353/364/371/409 + CTU-Normal-14/18/30 (below) | yes (2aac6e1) | design failed (no budget allowed); test set NOT scored, stays unseen |
| R7 (28-29 Dec) | the same eight R6 captures (never converted or scored in R6) | yes (3f3d34f; design c52aa38; hosts 0562dba) | Not met. E2+SB (per-host self-baseline) 71.0% malware flows vs E2 (live rule) 69.8%, Normal FPR 2.778% vs 2.776%, owner 3.84% both, A1-A5 both. Per capture E2+SB catches more on 3 of 5 (HTBot 3.5% to 29.4%, Hancitor 0.04% to 93.3%, Dynamer 91.2% to 92.4%; first alert on Dynamer after 6.2 h instead of 5.1 days). Small gain, not a finish-line result; SB never scored the owner captures. Now SEEN. |
| R8 (29 Dec) | Stratosphere 262 Sennoma, 264-1 Emotet, 270 WannaCry, 274 Razy + CTU-Normal-22/32 (below) | yes (8b3bff1) | design failed in both runs (no budget keeps CTU-Normal-21 at or below E2 alone; held-out malware 69.6-79.5% vs E2 59.5%); test set NOT scored, stays unseen |
| R9 (29 Dec) | the R8 test set (never converted or scored in R8) | yes (1f2f319) | design failed (one run): no (B, k) keeps CTU-Normal-21 at or below E2 alone; held-out malware 69.5-84.6% vs E2 59.5%; test set NOT scored, stays unseen |
| R10 (29 Dec) | the R8 test set (converted and scored once in R10) | yes (6041c0e) | design passed (B=0.5%); test: malware 0.06% to 25.4%, normal FPR 2.26% to 1.73%, owner 3.84% to 2.52%, but A1/A2c missed: not live |
| R11 (1-2 Jan 2027) | Stratosphere 217-1/219-1/224-1/231-1/232-1 + CTU-Normal-12/31 (ZERO_DAY_R11_PREREG.md) | yes (90a2f3e) | design failed (one run): JA3 novelty adds 0.03-0.06% malware flows, owner home FPR 19-23%; test set NOT scored, stays unseen |
| R12 (2 Jan 2027) | the R11 set (scored once in R12; CoreBot dropped by the host check) | yes (6f61f71) | Not met. Arm A (FM in the live rule, B=0.2%): 97.64% malware flows (95% 74.7-99.997) vs live 10.18%, mean over captures 91.9% vs 6.4%, pooled normal FPR 1.60% vs 1.94%, owner 2.19% vs 3.84%; but CTU-Normal-12 13.82% (over 5%) and lab step A2c missed: not live. Arm B failed at design. Now SEEN. |
| R13 (2 Jan 2027) | Stratosphere 162-2 Upatre, 169-2 Miuref, 189-2 Vawtrak, 198-1 Allaple, 67-3 Cridex + CSE-CIC-IDS2018 Wed-14-02 workstations 172.31.64.111/.115 (ZERO_DAY_R13_PREREG.md, amendment A: the malware-traffic-analysis.net source could not be used) | yes (308d421, amendment A) | design FAILED (one run): held-out malware 79.8-89.8% vs E2 51.2%, but CTU-Normal-07 16.5-17.1% and CTU-Normal-12 13.8-17.4% FPR, and A1/A2c missed (the lab capture holds only 4 and 9 scan ports); test set downloaded, NOT converted or scored, stays unseen |
| R14 (2 Jan 2027) | the R13 set minus Upatre/Vawtrak (payload rule) + IoT-23 Echo/Hue (ZERO_DAY_R14_PREREG.md) | yes (52c1b4b) | Not met (last round, no R15). R14 (R12 FM + per-network thresholds learned from the first 30 min, B=1%): 6.20% malware flows vs live 5.56% (design estimate was 88.1%), 4.05% if learned while infected; FPR after learning CSE 1.87/2.80%, Echo 1.03%, Hue 27.63% (live 27.91%), owner lab 2.68%, home 9.73%; A2c missed. Now SEEN. |


## R2 pre-registration (written 26 Dec 2026, before any R2 design or training)

**Data.** Source: CTU-13, Stratosphere Lab, CTU Prague, `https://mcfp.felk.cvut.cz/publicDatasets/`.

| Key | CTU folder | CTU-13 scenario | Bot (per dataset documentation) | Length | Infected hosts |
|---|---|---|---|---|---|
| s05 | CTU-Malware-Capture-Botnet-46 | 5 | Virut | 30 min | 147.32.84.165 |
| s07 | CTU-Malware-Capture-Botnet-48 | 7 | Sogou | 21 min | 147.32.84.165 |
| s11 | CTU-Malware-Capture-Botnet-52 | 11 | Rbot | 16 min | 147.32.84.165, .191, .192 |

- Files: for each scenario, the truncated full capture (`*.truncated.pcap.bz2`: botnet, normal and background traffic;
  headers only) and the labelled bidirectional NetFlow (`detailed-bidirectional-flow-labels/*.binetflow`).
- Fetched by `ctu13_fetch.py` into `phase-2/sentinel-ai-ml/data/ctu13_r2/`. The SHA-256 of every file is in
  `ctu13_r2_sha256.json`, committed together with this file.
- Flows: Java CICFlowMeter 98a5eba, the same exporter as every other test.

**Labels** (the CTU-13 IP rule from the scenario READMEs, applied to the Java flows):
- **Botnet:** every flow whose source or destination is an infected host of that scenario.
- **Normal:** flows whose source or destination is one of the reliable normal hosts 147.32.84.170, .134 or .164, and
  which do not involve an infected host.
- The web, DNS and Matlab servers are left out, as the READMEs mark them "not so reliable".
- **Excluded:** all other flows (background). They are kept only as stream context.

**Metrics** (per scenario and pooled; Wilson 95% intervals):
1. Botnet flow recall.
2. Infected-host recall: infected hosts with at least one alert on their botnet flows, out of 5.
3. False-alarm rate on Normal flows, and normal hosts with any alert.
4. Per-site calibration variant: the threshold is taken from the Normal flows in the first 25% of each capture's time
   (the same false-alarm budget as the model's own operating point). It is tested on the remaining 75%: Normal flows
   for false alarms, all Botnet flows for recall.

**Finish line:** pooled Botnet flow recall above 95% AND Normal false alarms below 5%. Infected-host recall is reported
next to it.

**Candidates** (decided now): v11j (live), v11u (R1), and the R2 models v11m and beacon v2, each with and without
per-site calibration and with and without beacon v2.
- R2 may use for design and training: CICIDS2017 (all days), CSE-2018 (now seen), the owner's TRAIN halves, and the
  21 Dec lab capture's attack steps for checking only.
- R2 may not use CTU-13.

## R2 outcome (26 Dec 2026)

The R2 test was invalid, and that is my mistake: the pre-registration names "truncated" captures, but I did not check
before fixing the set what the truncation removes. Each packet keeps about 51 of its 857 bytes (all 50,000 packets checked
in s07). Java CICFlowMeter computes payload from the captured bytes, so "Total Length of Fwd/Bwd Packet" and all other
payload features are 0 in every flow (138,905 of 138,905 in s07). No model was built for such input.
For the record, the numbers are in `zero_day_r2_table.md`. Example: v11j 0% botnet / 14.3% Normal FPR;
v11m 10.7% / 71.4%; with per-site calibration, v11m 0% / 1.7%. They are not used as a result.

What R2 did produce, on valid data (the owner's held-out test half, test part after calibration):
- v11m (v11u recipe + CSE-2018 benign hosts): owner FPR 0.24%, all 5 lab steps A1-A5.
- v11u: 1.61%, all 5 steps.
- v11j: 4.27%, 4 of 5 steps (A4 missed).
- beacon v2 alone: 0.011% owner FPR, A5 only.

Lesson, now a rule for every round: before a set is fixed, check that its packets are not truncated (captured length =
original length) and that the flows have non-zero payload bytes.

## R2b pre-registration (written 26 Dec 2026, before any R2b scoring; R2b reuses the R2 models unchanged)

**Data.** Source: Stratosphere Lab, CTU Prague, `https://mcfp.felk.cvut.cz/publicDatasets/`. Full pcaps, not truncated;
checked by `ctu13_r2b_fetch.py`, which records the share of truncated packets. SHA-256s are in `ctu13_r2b_sha256.json`.

| Key | CTU folder | What it is | Labels |
|---|---|---|---|
| bot_s01_neris | CTU-Malware-Capture-Botnet-42 (CTU-13 scenario 1, Neris) | `botnet-capture-20110810-neris.pcap`, captured on the infected VM interface | Botnet = every flow to or from the infected host 147.32.84.165 |
| bot_s06_donbot | CTU-Malware-Capture-Botnet-47 (scenario 6, Donbot) | `botnet-capture-20110816-donbot.pcap`, same | same |
| bot_s08_qvod | CTU-Malware-Capture-Botnet-49 (scenario 8, Qvod) | `botnet-capture-20110816-qvod.pcap`, same | same |
| normal_20 | CTU-Normal-20 | `2017-04-30_win-normal.pcap`, a normal Windows host | Normal = every flow to or from 10.0.2.15 |
| normal_24 | CTU-Normal-24 | `2017-04-19_win-normal.pcap` | same |
| normal_26 | CTU-Normal-26 | `2017-04-28_normal.pcap` | same |

- Flows: Java CICFlowMeter 98a5eba. Flows that involve neither labelled host are excluded and counted.
- None of these six captures has been used before by any model or by any round.

**Metrics** (Wilson 95% intervals):
1. Botnet flow recall, per capture and pooled.
2. Normal false-alarm rate, per capture and pooled.
3. Per-site calibration: the threshold comes from the first 25% (by time) of each normal capture, at the model's own
   false-alarm budget. False alarms are tested on the remaining 75%. The bot captures hold no normal traffic, so recall
   is measured at the median of the three normal-capture thresholds. That is a different network from the 2011 bot
   captures; this is a limit of the calibration test.

**Finish line:** pooled Botnet flow recall above 95% AND pooled Normal false alarms below 5%. The owner's network must
stay below 5% with lab steps A1-A5 (already measured in R2: see above).

**Candidates** (unchanged from R2): v11j, v11u, v11m, beacon v2, the "+ beacon v2" OR-combinations, each fixed and
per-site calibrated.

## R2b outcome (26 Dec 2026)

Flows: Java CICFlowMeter on the six full pcaps.
- Bot captures: Neris 22,141 flows, Donbot 4,767, Qvod 11,095.
- Normal hosts: 22,345, 8,428 and 16,878 flows.
- Excluded (not to or from the labelled host): 751.
- Every capture has non-zero payload bytes: 5.5% to 42.5% of bot flows, 89% to 94% of normal flows.

Full table: `zero_day_r2b_table.md` (Wilson intervals in the JSON). Pooled numbers:

| Candidate | Bot flows caught | Normal false alarms | Owner false alarms | Lab steps |
|---|---|---|---|---|
| v11j (live), fixed | 27.2% | 0.38% | 4.27% | 4 of 5 |
| v11m, fixed | 23.8% | 0.065% | 0.24% | 5 of 5 |
| v11j, per-site | 39.7% | 5.59% | 5.43% | 4 of 5 |
| v11m, per-site | 38.4% | 0.99% | 1.97% | 5 of 5 |
| beacon v2, per-site | 39.7% | 1.60% | 1.48% | 3 of 5 |
| v11u + beacon v2, per-site | 47.2% | 2.58% | 2.90% | 5 of 5 |
| v11m + beacon v2, per-site | 47.2% | 2.49% | 3.43% | 5 of 5 |
| v11j + beacon v2, per-site | 50.5% | 6.82% | 6.79% | 5 of 5 |

What it means:
- The finish line (more than 95% of bot flows at under 5% false alarms) is not met. The best result inside 5% false
  alarms catches about half of the unseen bot flows, on all three bots.
- Per-capture recall is very uneven: Qvod 86%, Donbot 53-54%, Neris 26%. Neris sends many plain web and DNS requests
  that look like normal browsing, one flow at a time.
- Host level: every candidate raises at least one alert on each of the 3 infected hosts. A per-flow recall of 95% may not
  be reachable from flow statistics alone, because a large part of a bot host's traffic is ordinary-looking traffic.
- Two ideas help on unseen data:
  - Per-site calibration (a threshold learned from the first 25% of a site's own normal traffic): roughly +15 points of
    recall for the flow models, at a false-alarm cost that stays under 5% except for v11j.
  - Adding beacon v2 to a flow model: roughly +8 points more.
- Limit of the calibration test: the bot captures have no normal traffic, so their threshold is the median of the
  three CTU-Normal thresholds, which come from a different network and year (2017 vs 2011).
- No switch of the live decider. No candidate beats v11j on both the owner's network and the unseen set at a fixed
  threshold. The per-site variants need a learning period on the site; that is a deployment change, so I report it
  first.
- Counting: R2 was an invalid test, and R2b gave a real gain, so the stop rule (two rounds in a row with no gain) is not
  reached.

## R3 pre-registration (written 26 Dec 2026, before any R3 design, tuning or scoring)

**New idea: host-level escalation.** One alert on a flow is weak. Several alerts from the same source host in a short
time are strong evidence that the host itself is infected. After that, the host's other suspicious flows are flagged
too, with a looser threshold.

**Rule E(base, k)**, decided now:
- The host is the flow's Src IP (the side that opened the connection).
- A host is escalated at time T when it has at least k base alerts in the 30 minutes up to T.
- While escalated, a flow from that host is an alert if its score is above a low threshold. Escalation lasts 2 hours,
  and each new base alert extends it to 2 hours from that alert.
- The low threshold comes from per-site calibration, as in R2b but at a 20% false-alarm budget instead of the model's
  own. With an OR of two models, each part has its own low threshold.
- Bases: v11m + beacon v2 (per-site) is the primary candidate, with v11u + beacon v2 (per-site) and v11j (per-site)
  also reported. All models are unchanged from R2.
- **k is chosen only on seen data**, from {2, 3, 5, 10, 20}: the smallest k for which at most 5% of benign hosts are
  escalated AND the benign flow false-alarm rate with escalation stays under 5%. The design benign data is the
  R2b CTU-Normal-20/24/26 hosts and the CICIDS2017 Friday hosts that have no attack-labelled flows. Neither was in
  v11m's training; beacon v2 saw a sample of Friday benign flows, which is a limit. Recall on the R2b bot captures is
  also shown for design (seen).

**Design check on seen data, done before this file was committed and before any R3 test data existed as flows:**
- **Rule E alone fails.** At every k, 8-38% of the benign design hosts are escalated, and the benign flow false-alarm
  rate rises to 22-33%.
  - Reason: a busy normal host collects k alerts in 30 minutes from a small false-alarm rate.
  - Result: no k qualifies.
- **Rule E2 is added:** escalation also needs the base alerts to be at least a share f of the host's own flows in the
  same 30 minutes. f is chosen from {0, 0.2, 0.3, 0.5}.
- **The false-alarm criterion is made precise.** k and f are chosen on the benign flows of "clean" hosts, meaning hosts
  in no attack-labelled flow.
  - Why: on CICIDS Friday every extra false alarm after escalation came from the five Botnet-infected hosts
    (192.168.10.5/.8/.9/.14/.15) and the attacked server 192.168.10.50. Their benign-labelled flows are on an infected
    or attacked host.
  - Both rates are reported.
- **Selection rule.** Among (k, f) with at most 5% of benign hosts escalated and a clean-host flow false-alarm rate under
  5%, pick the highest recall on the R2b bot captures (seen).
- **Chosen** (`zero_day_r3_design.json`):

  | Base | k | f | Design R2b bot-flow recall | Clean-host false alarms | Benign hosts escalated |
  |---|---|---|---|---|---|
  | v11m + beacon v2 | 20 | 0.3 | 85.8% | 4.68% | 1.82% |
  | v11u + beacon v2 | 20 | 0.5 | 64.2% | 3.16% | 0% |
  | v11j | none qualifies | | | | |

  Without escalation, v11m + beacon v2 has 47.2% design recall. Most of the gain comes from flows of hosts already
  known to be infected; this is the inflation the host-level metrics below are there to expose.

**R3 final test data.** Source: Stratosphere Lab, CTU Prague. Full pcaps; truncation and non-zero payload are checked
before scoring. SHA-256s are in `ctu13_r3_sha256.json`.

| Key | CTU folder | Labels |
|---|---|---|
| bot_s02_neris | CTU-Malware-Capture-Botnet-43 (CTU-13 scenario 2, Neris), `botnet-capture-20110811-neris.pcap` | Botnet = flows to or from 147.32.84.165 |
| bot_s03_rbot | CTU-Malware-Capture-Botnet-44 (scenario 3, Rbot), `botnet-capture-20110812-rbot.pcap` | same |
| bot_s12_nsis | CTU-Malware-Capture-Botnet-53 (scenario 12, NSIS.ay), `botnet-capture-20110819-bot.pcap` | flows to or from 147.32.84.165, .191 or .192 |
| bot_s13_virut | CTU-Malware-Capture-Botnet-54 (scenario 13, Virut), `botnet-capture-20110815-fast-flux-2.pcap` | flows to or from 147.32.84.165 |
| normal_23 | CTU-Normal-23, `2017-04-18_win-normal.pcap` | Normal = flows to or from 10.0.2.15 |
| normal_28 | CTU-Normal-28, `2017-05-01_normal.pcap` | same |

**Metrics.** Each is reported without and with escalation, using Wilson 95% intervals.
1. Flow level: Botnet flow recall and Normal flow false alarms (test part after calibration), pooled and per capture.
2. Host level, kept separate from the flow level because escalation inflates flow recall on infected hosts: infected
   hosts with at least one alert (out of 6), and the time from a host's first flow to its first alert.
3. False-alarm cost of escalation on benign hosts:
   - the share of benign source hosts that get escalated, with the resulting flow false-alarm rate;
   - on the unseen normal hosts, on the owner's held-out half (home 23 Dec), and on the lab 21 Dec benign held-out half;
   - lab steps A1-A5 still caught.
4. Calibration: per normal capture, as in R2b. The bot captures use the median of the normal-capture thresholds (same
   limit as R2b).

**Finish line** (unchanged): pooled Botnet flow recall above 95% AND Normal false alarms below 5%, owner's network under
5% with A1-A5. Because escalation inflates flow recall, a finish-line result reached only with escalation will be
reported next to the host-level numbers and the no-escalation numbers, not on its own.

## R3 outcome (26 Dec 2026)

Flows (Java CICFlowMeter):
- Bot captures: Neris s2 29,216; Rbot s3 45,018; NSIS s12 7,617; Virut s13 83,530.
- Normal hosts: 19,386 and 13,746.
- Payload check: non-zero payload in 10-94% of bot flows and 82-90% of normal flows.

Full table: `zero_day_r3_table.md` and `zero_day_r3_table.json`.

**Flow level.** Normal FPR is measured on the unseen CTU-Normal hosts; owner FPR is lab plus home pooled (held-out half).

| Candidate | Bot flows caught (95% CI) | Neris / Rbot / NSIS / Virut | Normal FPR | Owner FPR | Lab steps |
|---|---|---|---|---|---|
| v11j (live), per-site, no escalation | 49.9% | 14.5 / 20.0 / 8.8 / 82.2% | 10.10% | 5.43% | 4 of 5 |
| v11m + beacon v2, per-site, no escalation | 52.2% (52.0-52.5) | 52.1 / 11.3 / 3.7 / 78.7% | 3.09% | 3.43% | 5 of 5 |
| **v11m + beacon v2, per-site, escalation k=20, f=0.3** | **87.4% (87.3-87.6)** | 91.9 / 87.3 / 10.8 / 92.9% | **3.09%** | 3.84% | 5 of 5 |
| v11u + beacon v2, per-site, no escalation | 54.3% | 52.8 / 17.4 / 3.9 / 79.3% | 3.52% | 2.89% | 5 of 5 |
| v11u + beacon v2, per-site, escalation k=20, f=0.5 | 82.9% | 91.6 / 87.7 / 3.9 / 84.4% | 3.52% | 3.06% | 5 of 5 |

**Host level** (reported apart from the flow level, as pre-registered):
- Every candidate catches all 6 infected hosts.
- First alert after the host's first flow: 0, 13.6, 0.1, 0.1, 0.1 and 2.1 minutes. The v11j values differ slightly.
- Escalation cannot make the first alert earlier. It only adds alerts after the host has already shown 20 alerts that
  make up at least 30% of its flows.

**False-alarm cost of escalation on benign hosts** (v11m + beacon v2):

| Where | Benign hosts escalated | Flow FPR without escalation | Flow FPR with escalation |
|---|---|---|---|
| Unseen CTU-Normal | 1 of 201 source hosts | 3.09% | 3.09% (unchanged) |
| Owner lab 21 Dec, held-out half | 10 of 549 (1.8%) | 3.39% | 3.81% |
| Owner home 23 Dec, held-out half | 0 of 18 | 6.08% | 6.08% |

On clean lab hosts only, the FPR goes from 2.83% to 3.29%. The home half is small (45 of 740 flows); its 95% interval is
4.6-8.0%, so it is over 5% on its own, though the owner's pooled rate is under 5%.

What it means:
- The finish line is not met: 87.4% of bot flows, not 95%.
- Escalation more than doubles flow recall on unseen bots without raising false alarms on unseen normal hosts. This is
  the inflation the coordinator named: once a host is known to be infected, its other suspicious flows are counted as
  caught. The honest headline is host level: 6 of 6 infected hosts caught within 14 minutes, at about 3% flow false
  alarms.
- The weak bot is NSIS.ay (scenario 12): 10.8% of flows. It has three infected hosts with few flows each (7,617 in
  total), so few hosts reach 20 alerts.
- No switch of the live decider. Escalation and per-site calibration are deployment changes, so I report them to the
  coordinator first.

## R4 pre-registration (written 26 Dec 2026, before any R4 scoring)

**New idea: DNS evidence per host** (`dns_host_evidence.py`; DNS records read from the pcap with tshark). Over the 30
minutes up to each flow, three measures for the source host:
- the share of its outbound flows to public addresses that it never looked up in DNS;
- the share of its DNS answers that were NXDOMAIN;
- the number of distinct names it looked up.

A host whose value is above the benign percentile on any of the three is "DNS-suspect". Rule E3 = E2 from R3 (k=20,
share 0.3, unchanged) OR a base alert on a DNS-suspect flow with at least k_alt base alerts in 30 minutes. Base:
v11m + beacon v2 with per-site calibration (unchanged since R2).

**Design on seen data only** (`zero_day_r4_design.json`). The design sets are the R2b and R3 CTU captures and the
owner's TRAIN halves.
- Percentiles were fitted on clean benign hosts, from {99, 99.9}; k_alt from {1, 2, 3, 5}.
- The selection rule at first used only pooled rates. It picked p=99, k_alt=2: design recall 90.1%, pooled clean-host
  false alarms 3.65%. But the owner's home train half then had 32% false alarms (the owner's PC escalated) and the R3
  normal hosts 8.6%.
- The rule now also needs **every** design benign site under 5% on its own. It then picks **p=99.9, k_alt=1**:
  - design recall 89.4%, against 87.1% for E2 alone and 51.3% with no escalation;
  - false alarms unchanged from E2 (pooled 2.16%; benign hosts escalated 0.41%);
  - NSIS (R3) goes from 10.8% to 23.2% and Neris s1 (R2b) from 76.3% to 91.9%.
- The unresolved-address share has a benign 99th percentile of 1.0, so it never triggers. Normal hosts in these
  captures also reach addresses with no DNS answer in the capture: cached names, and on the owner's network relayed
  traffic. The working signals are the NXDOMAIN share (above 0.039) and the distinct-name count (above 878).
- This is a small expected gain. The round mainly tests whether it holds on a different kind of malware.

**R4 final test data.** Selection rule fixed before looking at any of them:
- From Stratosphere captures CTU-Malware-Capture-Botnet-300-1 to -330-1, take in number order the first six that meet
  all of these:
  - one pcap of 100-500 MB;
  - a named family without "?" in the README;
  - a family not already taken.
- Result: 303 Sathurbot, 306 Artemis, 313 Ursnif, 320 CCleaner trojan, 322 Dridex, 323 Trickster (2017-2018 Windows
  malware).
- Normal: CTU-Normal-25, -27 and -29 (2017 Windows and normal hosts).
- Labels:
  - Malware = flows to or from the README's infected host (192.168.1.112, .115, .122, .112, .116 and .127
    respectively).
  - Normal = flows to or from 10.0.2.15.
- Truncation is checked by `ctu_r4_fetch.py`. Payload is checked before scoring. SHA-256s are in `ctu_r4_sha256.json`.
- This is a harder test: different malware kinds, not only bots, a different network (192.168.1.0/24) and different
  years from the training data.

**Metrics:** as in R3 (flow level and host level kept apart, with the escalation cost on benign hosts), for no
escalation, E2 and E3. **Finish line** unchanged.

## R4 outcome (26 Dec 2026)

Scored once, unattended, by `zero_day_r4_supervisor.py` after the pre-registration commit 91921fc. Results:
`zero_day_r4_table.json` / `.md`. Payload check passed (non-zero payload share 0.26-0.95 per capture). Labelled flows:
malware 167,312 (6 captures), Normal 88,490 (3 captures; the first 25% of each is used for per-site calibration, so
65,032 Normal flows are scored).

| Variant | Malware flows | 303 / 306 / 313 / 320 / 322 / 323 | Hosts | Normal FPR | Normal hosts escalated | Owner FPR (lab / home) |
|---|---|---|---|---|---|---|
| no escalation | 40.5% | 7.0 / 93.4 / 88.2 / 18.6 / 3.8 / 1.9 | 6/6 | 1.36% | 0/287 | 3.43% (3.39 / 6.08) |
| E2 (R3 rule, live) | 50.3% | 67.2 / 99.5 / 99.4 / 18.6 / 3.8 / 1.9 | 6/6 | 1.36% | 1/287 | 3.84% (3.81 / 6.08) |
| E3 p=99.9 k_alt=1 (R4 idea) | 54.4% | 67.2 / 99.5 / 99.4 / 35.1 / 17.9 / 1.9 | 6/6 | **26.7%** | 3/287 | **10.1%** (10.2 / 6.08) |

Minutes to first alert per infected host (same for all three variants): 0.0, 0.7, 0.1, 85.3, 0.0, 2887.2.

What this means:
- **The R4 idea fails.** DNS evidence escalated 3 of 287 normal hosts; they are busy hosts, so the Normal false-alarm
  rate went from 1.36% to 26.7%, and on the owner's lab test half from 3.8% to 10.2%. The design (seen data) showed no
  such cost, so the DNS percentiles do not carry over between networks. E3 is not used.
- **The live combo rule (E2) on a new kind of malware:** false alarms stay low (1.36%) and all 6 infected hosts are
  flagged, but only half the malware flows are caught. Three families are caught well (Artemis 99.5%, Ursnif 99.4%,
  Sathurbot 67.2%); three are nearly missed at flow level: CCleaner trojan 18.6%, Dridex 3.8%, Trickster 1.9%.
  Trickster's first alert comes after 48 hours, so in practice it is missed. These quiet families do not reach the
  escalation share (30% of the host's flows), so escalation does not help them.
- R3's 87.4% was on CTU-13 bots (IRC/HTTP C2, spam, click fraud). On 2017-2018 banking trojans and loaders the same
  rule gives 50.3%. Quote both.
- Per-site calibration is used here, as in R2b/R3; the live system uses fixed thresholds from the owner's network.
- Stop rule: R4 is the first round in a row without gain. One more round without gain ends the study.

**Post-hoc data check (written after scoring; does not change the pre-registered result above).**
- The Trickster capture (323) is not a valid test of detection. Its README names 192.168.1.127 as the infected host,
  but in the capture that address sends only local multicast/broadcast (SSDP, LLMNR: 100% of its 31,489 flows). The
  active Windows host is 192.168.1.117 (84,663 flows, all its DNS answers). So "Trickster 1.9%, first alert after
  48 h" measures alerts on multicast noise, not on Trickster.
- Without the Trickster capture, malware flows caught: no escalation 49.4%, E2 (live rule) 61.5%, E3 66.6%
  (n = 135,823). This is a sensitivity figure only; the pre-registered numbers stay as above.
- All R4 captures (and the CTU-Normal captures) carry 1970-based clock times; DNS and flow times use the same clock,
  so the time windows are consistent.
- Lesson for R5: before fixing a test set, check that each README host is the one with the traffic.

## R5 pre-registration (written 26 Dec 2026, before any R5 download or scoring)

**New idea: persistent hidden channels** (`zero_day_r5_table.py`). A host is "channel-suspect" when, in the last 6
hours, it has a channel (destination IP and port) with all of these:
- the destination is a public address that was never in a DNS answer to that host before the channel started;
- the port is not 53, 80, 123 or 443;
- the channel was active in at least B distinct 15-minute bins.

Rule E5 = E2 (R3, unchanged) OR a base alert on a channel-suspect flow with at least k_alt base alerts in 30 minutes.
Motivation: in R4, Dridex talked for days to hard-coded C2 addresses on ports 4343/4443/4843.

**Design on seen data only** (`zero_day_r5_design.json`). Design sets: R2b, R3 and R4 CTU captures (R4 without the
Trickster capture, see the R4 post-hoc note) and the owner's TRAIN halves. Grid: B in {8, 12, 16}, port rule
{non-standard, any}, k_alt in {1, 3}. Selection: every design benign site keeps its benign flow FPR under 5% (home: no
higher than E2), benign hosts escalated at most 1%, then the highest design recall.
- Chosen: **B=8, non-standard ports, k_alt=1**. Design recall 80.4% vs 76.9% for E2 and 50.5% with no escalation;
  false alarms unchanged on every design site (pooled clean-host FPR 1.86%).
- The "any port" rule escalated a normal host in R2b (10.7% FPR there), so non-standard ports are needed.
- The whole gain comes from one capture: Dridex 3.8% -> 31.0%, and that is the capture that gave the idea. Other
  quiet bots (NSIS 10.8%, CCleaner 18.6%) do not change. So the expected gain on unseen data is small and uncertain.

**R5 final test data.** Selection rule fixed before downloading any of them:
- From Stratosphere captures CTU-Malware-Capture-Botnet-331-1 onward, take in number order the first six that meet
  all of these:
  - one pcap of 100-500 MB;
  - a specific family name in the README: not "Unknown", "PUA", "access to ...", or a generic type such as "Trojan
    Downloader" or "Miner Trojan";
  - a family not used in an earlier round (so 346 Dridex is skipped).
- Result: 339 WebCompanion, 345 Cobalt, 347 BitCoinMiner, 349 Adware.Adload, 350 Mansabo, 351 CoinMiner.XMRig.
- Normal: the unused CTU-Normal captures with one pcap of 100-500 MB, in number order: CTU-Normal-7 (Linux P2P,
  host 10.0.0.46), -21 (Kali Linux, Alexa top sites, host 192.168.1.191) and -33 (Windows 7, host 10.0.2.15).
- Labels: malware = flows to or from the README's infected host (.119, .121, .126, .122, .126, .121 in
  192.168.1.0/24); Normal = flows to or from the README's normal host.
- **New check (R4 lesson):** before scoring, the README host must be the host with the most flows to public
  addresses in its capture (`zero_day_r5_supervisor.py` stops otherwise). A capture that fails is replaced by the next
  eligible capture in number order, and this is recorded here before scoring.
- **Host check fix (2026-12-27, before any scoring).** The first run stopped on 345 Cobalt, 347 BitCoinMiner and
  349 Adload because the busiest "host" was 8.6.0.1. That is not a host: those rows have Protocol 0 and go to
  8.0.6.4 port 0, i.e. non-IP frames that CICFlowMeter misreads (11,491 to 45,009 such rows per malware capture). The
  check now ignores Protocol 0 rows and counts only private source hosts (the README host is a local host). With that
  fix the README host is the busiest, and the only, private host with public traffic in all 9 captures, so no capture
  is replaced. Scoring and labels are unchanged. Small captures: 345 Cobalt has 485 flows on its host and 349 Adload
  only 53, so their per-capture numbers are noisy.
- Truncation and SHA-256 are checked by `ctu_r5_fetch.py` and recorded in `ctu_r5_sha256.json` (committed after the
  download, before scoring). Payload is checked before scoring.
- This is a harder and wider test: adware, miners, a Cobalt Strike-type capture, and Linux normal hosts (P2P traffic
  looks like a botnet).

**Metrics:** as in R4, for no escalation, E2 (live rule) and E5. **Finish line** unchanged. If E5 gives no gain over
E2 on this set, R5 is the second round in a row without gain and the zero-day study stops with a final report.

## R5 outcome (27 Dec 2026)

Scored once by `zero_day_r5_supervisor.py` after the pre-registration (6be46df), the SHA-256 commit (ddb3f1c) and the
host-check fix (0eb8e3f, all 9 README hosts pass). One more fix before any score was seen: the Cobalt capture is
published cut short in the middle of its last packet, so tshark returns code 14 after reading every complete packet;
`dns_host_evidence.dns_records` now accepts only that case. Results: `zero_day_r5_table.json` / `.md`. Labelled flows:
malware 193,883 (6 captures), Normal 23,346 (3 captures; first 25% of each used for per-site calibration, 20,282 scored).

| Variant | Malware flows | 339 / 345 / 347 / 349 / 350 / 351 | Hosts | Normal FPR | Normal hosts escalated | Owner FPR (lab / home) |
|---|---|---|---|---|---|---|
| no escalation | 1.29% | 1.2 / 19.2 / 2.4 / 45.3 / 1.0 / 0.07 | 6/6 | 3.97% | 0/479 | 3.43% (3.39 / 6.08) |
| E2 (R3 rule, live) | 1.43% | 1.2 / 75.3 / 2.4 / 45.3 / 1.0 / 0.07 | 6/6 | 4.44% | 5/479 | 3.84% (3.81 / 6.08) |
| E5 B=8 nonstd k_alt=1 (R5 idea) | 1.53% | 1.2 / 75.3 / 2.6 / 45.3 / 1.3 / 0.07 | 6/6 | 4.44% | 5/479 | **7.92%** (7.95 / 6.08) |

Minutes to first alert per infected host (same for all three variants): 2952.5, 52.2, 3371.8, 2532.5, 251.4, 2600.6.

What this means:
- **The R5 idea fails.** E5 adds 0.1 points of malware flows and doubles false alarms on the owner's lab test half
  (3.8% to 7.9%). The design (owner TRAIN half and seen sets) showed no such cost. E5 is not used.
- **The live rule (E2) almost does not see these families.** 1.43% of malware flows; per capture: WebCompanion
  (P2P adware) 1.2%, BitCoinMiner 2.4%, Mansabo 1.0%, XMRig 0.07%. Cobalt (75.3%, 485 flows) and Adload (45.3%, only 53
  flows) are small and noisy. All 6 hosts get at least one alert, but for 4 of 6 the first one comes after 42-56 hours,
  so in practice they are missed.
- Why (post-hoc profile of the malware flows, not used for any choice): WebCompanion is BitTorrent-style UDP (89% UDP,
  ports 51413/6881, 2,231 destinations); BitCoinMiner speaks Stratum on port 3333 to 5 destinations; Mansabo and XMRig
  are long TLS sessions on 443/449 to 16-24 destinations. None looks like the botnets the models learned (CICIDS2017 Ares
  bot, CTU-13 IRC/HTTP C2), and a miner session to a pool looks like ordinary long-lived HTTPS at flow level.
- Normal FPR is higher than in R4 (3.97% vs 1.36% without escalation). This set includes Linux P2P (CTU-Normal-7) and
  Kali (-21) hosts; the table does not split Normal FPR per capture, so the cause is not shown.
- Quote together: R3 87.4% (CTU-13 bots), R4 50.3% (banking trojans and loaders), R5 1.43% (adware and miners). The
  detector is a botnet/C2 detector; it is not a general malware detector.
- Counting: R4 and R5 are two rounds in a row without gain. Under the owner's 26 Dec amendment the study does not stop;
  the next round (R6) must use a genuinely different idea class.

## R6 pre-registration (written 28 Dec 2026, before any R6 download, design run or scoring)

**New idea class (owner's 26 Dec amendment): a supervised host-window model.** R2-R5 used flow models trained on
CICIDS2017 (+ CSE-2018 benign) with host rules on top. R5 showed that families unlike the training botnets are almost
not seen. R6 learns host *behaviour* per 15-minute window instead, from many families and networks.
- Features (`host_window.py`): per local (private, unicast) host and 15-minute bin, 20 shares and counts: flows, peers,
  ports, peer/port entropy, top-peer and top-port share, UDP, DNS, non-standard-port (not 53/80/123/443), zero-payload,
  small-flow and public-peer shares, mean log duration and bytes, out/in bytes, inter-arrival CV, and causal 6-hour
  persistence of the window's peers. No IP address or port number is a feature. Protocol-0 artefact rows are dropped.
- Model: XGBoost (300 trees, depth 4, fixed seed 20261228); each capture/network weighted equally, both classes the same
  total weight (`zero_day_r6_table.py`).
- Training data (all SEEN): R2b, R3, R4 (without 323 Trickster, invalid label), R5 malware and CTU-Normal captures;
  CSE-2018 bot victims (windows with a C2 flow = malware; other victim windows left out; other hosts = benign);
  CICIDS2017 Monday hosts (benign); the owner's lab 21 Dec and home 23 Dec TRAIN halves (benign; windows with a lab
  attack flow left out). The owner's TEST halves are never used for training or design.
- Variant scored: **E2+HW** = E2 (the live combo rule, per-site calibration exactly as R3-R5) OR the flow's local host
  has a window score at or above the HW threshold in the flow's bin. Compared with E2 alone and no escalation.
- HW threshold: the highest score so that at most a budget B of benign flows (each benign network weighted equally)
  fall in alerted windows of the training data. B is chosen from {0.2%, 0.5%, 1%, 2%} by
  `zero_day_r6_table.py design` on SEEN data only: leave-one-capture-out (each R2b-R5 capture and each owner TRAIN half
  held out in turn); allowed B = every held-out benign site under 5% flow FPR with E2+HW; chosen = highest pooled
  malware-flow recall. The chosen B and the design numbers are committed before any R6 test flow exists. The final model
  is then trained once on all design data and frozen.
- Known limit, stated now: the HW part alerts at the end of a 15-minute bin, so it is up to 15 minutes late.

**R6 final test data.** Selection rule fixed before downloading any of them:
- From Stratosphere CTU-Malware-Capture-Botnet-352-1 onward (index checked 352-419 on 28 Dec), in number order, every
  capture that has one main pcap of 15-600 MB (helper pcaps under 2 MB are ignored), a specific family name in the README
  (not empty, "100 malware", or a generic engine label such as "Trojan:Win32/Wacatac.B!ml" or "Trojan/Miner/CoinMiner"),
  and a family not used in an earlier round or earlier in this list.
- Result: 352 CoinStealer (2018-05-04_win19.pcap, host 192.168.1.129), 353 Simda (2018-05-07_capture.pcap, README names
  no host), 364 HtBot/Proxyback (2018-05-08_capture-win-20.pcap, host 192.168.1.130), 371 Trojan.Dynamer
  (2017-2-20_win10.pcap, host 192.168.1.120), 409 Hancitor (2021-11-15_win4.pcap, host 192.168.1.114). Only five
  qualify (373 is HtBot again; 354/355/369/372 are over 600 MB; 400 is a generic engine label; the rest are under 15 MB or
  unnamed).
- Normal: unused CTU-Normal captures with one main pcap of 15-900 MB, in number order, skipping any whose pcap has the
  same date and file name as a used capture (CTU-Normal-12 = 2013-12-17_capture1 like Normal-7): CTU-Normal-14
  (Windows 7, home ISP, 403 MB), -18 (Windows 7, Facebook chat, 16 MB), -30 (Kali Linux, top-500 HTTPS sites, 833 MB).
- Labels: malware = flows to or from the README's infected host; Normal = flows to or from the README's normal host.
  Where the README names no host (353, all three Normal), the labelled host is the busiest private host with flows to
  public addresses (Protocol-0 rows ignored), decided by the supervisor before scoring and written to the log.
- Same checks as R5 before scoring: truncation and SHA-256 (committed after download), payload, and the host check (a
  README-named host must be the busiest private host with public traffic; a failing capture is replaced by the next
  eligible capture in number order, recorded here before scoring).

**Metrics:** as in R5 (malware flows pooled and per capture, hosts caught and minutes to first alert, Normal FPR and
escalated hosts, owner FPR on the TEST halves, lab steps A1-A5) for no escalation, E2 and E2+HW. **Finish line**
unchanged. A live switch needs a gain on the unseen set AND owner FPR under 5% with A1-A5, and a report to the owner
first.

**R6 fix (2026-12-28, after the first prep, before any design number).** The first prep of R2b gave 0 malware windows:
CTU-13 bot hosts are the university's public 147.32.84.x addresses, and `host_window.endpoint_rows` kept only private
hosts. The labelled host of every CTU capture is now also a local host (`extra_local`); nothing else changes, and all
R6 test hosts are private 192.168.1.x / README-less busiest private hosts, so the test path is unaffected. The R2b cache
was deleted and rebuilt.

## R6 outcome (28 Dec 2026): the design rule rejects every budget; the R6 test set was not scored

`zero_day_r6_table.py design` (leave-one-capture-out on SEEN data, `zero_day_r6_design.json`) found no budget that
keeps every held-out benign site under 5% flow FPR, so by the pre-registered rule the HW part is not used and there is
nothing new to test. The eight R6 test captures were downloaded and hashed (11e5684) but never converted or scored:
they stay unseen and can serve a later round.

| Budget B | Malware flows, E2+HW (pooled held-out) | Malware flows, E2 alone | Benign flow FPR, E2+HW | Benign FPR, E2 alone |
|---|---|---|---|---|
| 0.2% | 89.7% | 49.8% | 21.5% | 2.2% |
| 0.5% | 92.0% | 49.8% | 22.5% | 2.2% |
| 1% | 93.7% | 49.8% | 23.6% | 2.2% |
| 2% | 94.1% | 49.8% | 24.2% | 2.2% |

At B = 0.2%, the held-out benign sites that break the rule are: owner lab TRAIN half 59.3% (E2 alone 1.6%),
CTU-Normal-7 98.1% (2.7%), CTU-Normal-33 93.1% (3.5%), CTU-Normal-26 22.2%, owner home TRAIN half 8.0% (4.2%),
CTU-Normal-21 5.0%.
- Reading: the window model separates the malware captures very well (most held-out malware captures 85-100%), but
  any benign network it has not seen looks "malicious" to it. The cause is probably too little benign diversity:
  2,461 benign windows from 15 networks against 11,441 malware windows. With so few benign windows, a model can learn
  "this kind of network" instead of "this behaviour". This is a reading of the numbers, not a tested cause.
- The high design recall must NOT be quoted as a result: it comes with 21-24% benign FPR and fails the rule.
- Live system unchanged (v11m_combo with E2).
- Next idea class (R7), to be pre-registered before any run: either a far larger and more varied benign window corpus
  (many normal networks) or a per-host self-baseline (each host compared only with its own past), so that an unseen
  network is not judged against other networks.

## R7 pre-registration (written 28 Dec 2026, before any R7 design run or scoring)

**New idea class: per-host self-baseline** (`zero_day_r7_table.py`). R6 showed that a model trained across networks
calls any unseen benign network malicious. R7 compares each host only with ITSELF; no model is trained.
- Windows and features: the R6 15-minute host windows (`host_window.py`, 20 features, with the `extra_local` fix).
- Learning period: a host's first L active windows (L in {4, 8, 16} = 1, 2 or 4 hours of activity) are its baseline.
  Every later window gets the score max_f |x_f - median_f| / max(1.4826 MAD_f, floor_f), with floor_f = 10% of the
  feature's standard deviation over all SEEN benign windows. Windows in the learning period never alert.
- Variant scored: **E2+SB** = E2 (live combo rule, per-site calibration as R3-R6) OR the flow's local host has a
  score at or above the SB threshold in that bin. Compared with E2 alone and no escalation. SB alerts are up to 15
  minutes late (raised at bin end); minutes to first alert are reported with that delay.
- Threshold: for budget B in {0.2%, 0.5%, 1%, 2%}, the highest score so that at most B of SEEN benign flows (each
  benign network weighted equally: CTU normals of R2b-R5, owner lab/home TRAIN halves, CICIDS2017 Monday, CSE-2018
  benign hosts) fall in alerted windows.
- Choice rule (SEEN data only, `design`, committed before the test captures are converted): allowed (L, B) = every
  seen benign site (CTU normal capture, owner TRAIN half) under 5% flow FPR with E2+SB; chosen = highest pooled seen
  malware-flow recall (tie: lower FPR). There is no leave-one-out because nothing is trained, so the seen numbers are
  in-sample for the threshold; only the R7 test counts.
- If nothing is allowed, R7 fails at design and the test set stays unscored again.

**Limits stated before any number.** (1) Most Stratosphere captures start with the host already infected, so the
learning windows contain malware; SB can then only see changes inside the infection, and a host that is infected from
its first window can look "normal" to itself. (2) The owner captures are short: at most 10 windows per lab host and 3
per home host, so with L >= 4 SB scores few or no owner windows; a low owner FPR there says little about SB. A real
deployment learns from weeks of history, which no capture here has.

**R7 final test data:** exactly the R6 final test set and rules (section R6: captures, labels, busiest-private-host rule
for 353 and the three Normal captures, truncation/SHA-256 11e5684, payload and host checks, replacement rule). They
were downloaded and hashed in R6 but never converted, scored or looked at. Metrics and finish line as in R5/R6; a live
switch needs a gain on the unseen set AND owner FPR under 5% with A1-A5, and a report to the owner first.

**R7 design-rule amendment (28 Dec 2026, after the first design run, before any R7 test capture was converted).**
The first run allowed nothing: in every (L, B) the only site at or over 5% was CTU-Normal-21 at 5.003%, which is
exactly E2 alone there (0% of its windows get past learning, so SB adds nothing). The rule could not be met by any
variant, including the live rule itself. Amended rule: every seen benign site under 5% flow FPR with E2+SB, OR, where
E2 alone is already at or over 5%, E2+SB not above E2 alone. Everything else is unchanged. This changes a choice on
SEEN data only; the test captures are still untouched. Both runs are kept (`zero_day_r7_design_run1.log`).

**R7 added checks (28 Dec 2026, written before the R7 test is scored; the frozen design, L=16, budget 2% and threshold
7.3 are NOT changed).** At the owner's wish for more certainty: (1) design-stage leave-one-network-out: for the chosen
L and budget, the threshold is recomputed without each seen benign network in turn and that network's flow FPR is
measured with it (`zero_day_r7_table.py robust`, output `zero_day_r7_robust.json`); (2) a capture-clustered bootstrap
(2000 resamples, 10 seeds) of the seen pooled numbers. The design has no random step, so seeds vary only the bootstrap.
(3) The test table adds, next to the existing flow-level Wilson 95% intervals, host-level Wilson intervals (infected
hosts caught, benign hosts escalated) and capture-clustered bootstrap intervals for botnet recall and benign FPR.
Flow-level Wilson intervals are too narrow because flows of one host are not independent; the host and capture
intervals are the ones to quote. Whatever (1) shows is reported; it cannot change the design after the fact.

**R7 added-check results (seen data only, before the test).** Leave-one-network-out: all 13 seen benign networks pass
the rule with the threshold recomputed without them (threshold range 7.30-7.73, frozen 7.30), and SB adds no false
alarm on any of them. This is WEAK evidence: in 10 of the 13 networks no window gets past the 16-window learning period
(scored share 0%), and the largest share is 32% (Normal-26). Capture-clustered bootstrap, 95% intervals over 10 seeds:
E2+SB seen malware recall about 48-90% (pooled 72.3%), E2 alone about 22-78% (pooled 49.8%), E2+SB seen benign FPR about
1.7-3.1% (pooled 2.16%). The malware intervals are wide because a few captures carry most flows; the gain over E2 is
real on seen data but its size is uncertain. The R7 test is still unscored.

**R7 exporter memory setting (28 Dec 2026, before the test is scored; not a design change).** The laptop had only
1.1-1.5 GB free, so the remaining R7 test captures are converted with a Java heap of 1200m (container limit 1600m) and
a free-RAM gate of 1600 MB instead of 2g / 2600m / 2500 MB. Proof first: `mal_364_htbot` (already converted at 2g) was
converted again at 1200m. Both CSVs have 31,633 lines and the same SHA-256 (byte-identical). If Java runs out of memory
on a larger capture, the supervisor stops and that capture goes back to the 2g setting. Captures 352, 353, 364 and 371
were converted at 2g.

## R7 outcome (29 Dec 2026, single scoring of the test set)

Scored once by `zero_day_r6_supervisor.py r7` (frozen design: L=16 windows, budget 2%, threshold 7.30). Hosts by the
pre-registered rule; all four README hosts matched the busiest host. 518,245 malware flows in 5 captures, 67,235
benign flows in 3 Normal captures (47,949 in the TEST part), owner lab 52,009 and home 740 TEST-half flows.

| Variant | Malware flows (Wilson 95%) | Capture bootstrap 95% | Per capture 352 / 353 / 364 / 371 / 409 | Infected hosts (Wilson 95%) | Normal FPR (capture bootstrap 95%) | Normal hosts escalated (Wilson 95%) | Owner FPR | Lab steps |
|---|---|---|---|---|---|---|---|---|
| no escalation | 60.14% (60.00-60.27) | 0.9-69.5 | 70.2 / 0.7 / 3.5 / 48.0 / 0.04 | 5/5 (56.6-100) | 2.770% (2.13-3.54) | 0/342 (0-1.1) | 3.43% | A1-A5 |
| E2 (live rule) | 69.77% (69.64-69.89) | 0.9-80.6 | 77.7 / 0.7 / 3.5 / 91.2 / 0.04 | 5/5 (56.6-100) | 2.776% (2.13-3.59) | 6/342 (0.8-3.8) | 3.84% | A1-A5 |
| E2+SB (R7) | 70.99% (70.86-71.11) | 6.3-86.6 | 78.1 / 0.7 / 29.4 / 92.4 / 93.3 | 5/5 (56.6-100) | 2.778% (2.30-3.59) | 6/342 (0.8-3.8) | 3.84% | A1-A5 |

What it shows:
- SB adds 25,234 alert flows that E2 misses. The pooled flow gain is small (+1.2 points) because Coinstealer carries
  80% of all malware flows; the mean over captures rises from 34.6% (E2) to 58.8% (E2+SB). Hancitor, a slow and
  quiet host (2,524 flows), goes from 0.04% to 93.3%. On Dynamer the first live alert comes after 6.2 h instead of
  5.1 days.
- Simda (353) stays at 0.7%: its capture is shorter than the 16-window learning period (0% of windows scored).
- False alarms: one extra benign flow in the Normal captures, no extra escalated host. This is WEAK evidence: SB
  scored 0% of windows on Normal-14, 44% on Normal-18, 4.5% on Normal-30, and 0% of the owner lab and home windows
  (the owner captures are shorter than 4 h per host). The owner FPR is therefore the live rule's, not a test of SB.
- Home alone is 6.08% (45 of 740 flows) for every variant, including no escalation; the owner rule is on the pooled
  owner FPR (3.84%), as in all earlier rounds.
- Infected-from-start captures: the host learns its baseline while already infected. SB still caught Hancitor,
  HTBot (part) and Dynamer, because their behaviour changed after the first 4 h; a bot that behaves the same from the
  first minute would be invisible to SB.
- Finish line (>95% malware flows, <5% FPR, owner <5%, A1-A5): NOT met. Gain over E2 on this unseen set: yes on
  flows and on 3 of 5 captures, with no measured FPR cost; the FPR side is untested on the owner network.
- Live switch rule (better on the unseen set AND on the owner network): the owner side shows no difference because
  SB never scored there, so the rule is not met. R7 is not switched live. A shadow (log-only) run on the live
  network would be the way to get owner evidence.

**R7 shadow (29 Dec 2026).** `r7_shadow.py` runs inside the live combo decider as SHADOW only: it writes what R7 would
add to `reports/r7_shadow_log.jsonl` and never changes a live alert (checked on the Hancitor test capture through
`ComboDecider`: 9,510 flows, decisions identical with the shadow on and off; about 1.2 ms per flow). Off switch:
`SENTINEL_R7_SHADOW=0`. Replay/verify rows (test_run) are skipped. Live flows reach Phase 3 only from captures the
owner runs; the 25-minute capture is too short for R7 (16 active windows, at least 4 h per host), so
`scripts/live_capture_hours.ps1` (admin, default 6 h, pktmon multi-file so nothing is overwritten) is the way to get
owner evidence. Until such a capture is scored, R7 has no owner-network result.

## R8 pre-registration (written 29 Dec 2026, before any R8 download, design run or scoring)

**New idea class (26 Dec amendment, "multi-dataset training on now-seen sets"): a supervised FLOW model trained on
the study's own seen malware.** Every earlier flow model (v11j/v11m) was trained on CICIDS2017 attacks only; R5-R7
showed that families unlike those are hardly seen. Since R2b, 23 Stratosphere/CTU malware captures of 22 families
(corrected 29 Dec before any design run; the first text said 27 and 23 by a counting slip) have become SEEN. R8 trains on them. R6 (host windows) failed because unseen benign networks looked malicious; R8 uses
per-site calibration (each network's own first 25% of benign flows sets its threshold, exactly as the live combo) and
judges every design choice on held-out captures.
- Features: every numeric Java CICFlowMeter column except Flow ID, Src IP, Src Port, Dst IP, Dst Port, Timestamp and
  Label (Protocol kept). No address or port number is a feature.
- Model FM: XGBoost (400 trees, depth 6, learning rate 0.1, subsample 0.8, colsample 0.8, fixed seed 20261229). At most
  30,000 flows per capture (seeded sample); each capture weighted equally and both classes the same total weight.
- Training data (all SEEN): malware = flows to or from the labelled host of R2b, R3, R4 (without 323 Trickster, invalid
  label), R5 and R6 malware captures; benign = the R2b-R6 CTU-Normal captures (their first 25% only, the rest is
  held for FPR), the owner's lab 21 Dec and home 23 Dec TRAIN halves (lab attack flows left out), CSE-2018 hosts that
  never talk to the bot C2, and a seeded 30,000-flow sample of CICIDS2017 Monday. The owner's TEST halves are never used
  for training, design or calibration.
- Variants scored: no escalation, **E2** (live rule), **E2+SB** (R7 frozen), **E2+FM** (E2 OR FM alert) and
  **E2+SB+FM**. FM alerts do not feed the E2 escalation (kept separate so the live rule is unchanged).
- FM threshold, per site as in the live combo: the score that at most a budget B of the site's calibration flows (its
  first 25% benign) exceed; malware captures (no benign part) use the median threshold of the Normal sites of the same
  set; the owner uses the higher of its lab and home TRAIN-half thresholds. B is chosen from {0.5%, 1%, 2%}.
- Design rule (`zero_day_r8_table.py design`, SEEN data only): leave-one-capture-out. Each seen malware capture and each
  seen benign site in turn is left out of training, FM is retrained without it and scored on it. Allowed B: every
  held-out benign site under 5% flow FPR with E2+FM, or not above E2 alone where E2 alone is already at or over 5% (the
  R7 amendment, now written before the run). Chosen B: highest pooled held-out malware-flow recall. Capture-clustered
  bootstrap 95% intervals (2000 resamples) for the design numbers. If no B is allowed, R8 fails at design and the test
  set stays unscored. The final FM is then trained once on all design data, its SHA-256 written, and frozen.
- Known risks stated now: CTU malware and many CTU-Normal captures come from the same lab, so FM could learn the lab
  rather than the malware; the held-out-site check and the owner network are the guard. Flow models were weak across
  families before (R4-R5); R8 may fail the same way.

**R8 final test data.** Selection rule fixed before downloading any of them (the index and README pages were read on
29 Dec for sizes, family names and hosts only; no traffic file was opened):
- Malware: Stratosphere CTU-Malware-Capture-Botnet-250 to 302 (just before R4's range), in number order, every capture
  with one main pcap of 15-600 MB, a specific family name in the README, and a family not used in any earlier round or
  earlier in this list (TrickBot counts as Trickster, R4; Dridex R4; Artemis R4; HPEMOTET counts as Emotet). Result:
  **262 Sennoma** (2017-05-15_win16.pcap, 261 MB, host 192.168.1.126), **264-1 Emotet** (2017-06-24_win3.pcap, 83 MB, host
  192.168.1.113), **270 WannaCry** (2017-06-24_win9.pcap, 444 MB, host 192.168.1.119), **274 Razy** (2017-04-24_win13.pcap,
  20 MB, host 192.168.1.123). Skipped: 251/257/260/263 Dridex, 261-x/265-267/273 TrickBot, 264-2/268/269/271/272-1/276-x/
  279 Emotet again, 272-3 over 600 MB, 275 Artemis, 277 Trickster, 278 no name, the rest under 15 MB, 300/301 too large.
- Normal: unused CTU-Normal captures with one main pcap of 15 MB-2 GB (the 900 MB cap of R6 is raised because no other
  unused Normal capture qualifies), in number order, skipping DNS-only or filtered captures and any capture whose main
  pcap has the same date and file name as a used capture (CTU-Normal-31 = 2017-05-01_normal.pcap like Normal-30):
  **CTU-Normal-22** (2017-05-02_kali-normal.pcap, 1.6 GB, host 192.168.1.191) and **CTU-Normal-32** (2017-05-02_normal.pcap,
  822 MB, host 10.0.2.15; its DNS-only files are cuts of the same capture and are not used). Only two qualify; both are
  Kali Linux HTTPS browsing, so the unseen benign evidence is narrow (stated now).
- Labels: malware = flows to or from the README's infected host; Normal = flows to or from the README's normal host.
- Same checks as R6/R7 before scoring: SHA-256 and truncation (committed after download), payload, host check (the
  README host must be the busiest private host with public traffic; a failing capture is replaced by the next eligible
  capture in number order, written here before scoring). Java conversion at 1200m heap (byte-identical to 2g, R7); on
  an out-of-memory stop that capture is converted at 2g.

**Metrics:** as R7 (malware flows pooled and per capture with flow Wilson and capture-bootstrap 95% intervals, hosts
caught with Wilson intervals and minutes to first alert, Normal FPR and escalated hosts, owner FPR on the TEST halves,
lab steps A1-A5) for all five variants. **Finish line** unchanged. A live switch needs a gain on the unseen set AND on
the owner network (owner FPR under 5% with A1-A5), and a report first.

**R8 design amendment (29 Dec 2026, before any R8 design run or test download finished; stricter, not looser).**
Leave-one-capture-out would score a held-out malware capture with a threshold taken from Normal sites whose
calibration flows were in that fold's training data (scores too low, recall too high). The design therefore holds out
a whole SET per fold, exactly as the test will look (new malware + new Normal sites never trained on): folds R2b, R3,
R4, R5, R6 and the owner (lab and home TRAIN halves together). In each fold, each held-out Normal site and owner site
gets its threshold from its own first 25% and its FPR from the rest; held-out malware uses the median of its set's
Normal thresholds. CSE-2018 and CICIDS Monday have no flow-level E2 result, so they are training data only (never a
held-out site). Everything else in the R8 pre-registration is unchanged.

**R8 design run 1 (29 Dec 2026, seen data only): no budget allowed.** Held-out sets, E2+FM vs E2: pooled malware flows
73.7% vs 59.5% at B=0.5% (capture mean 71.7% vs 49.8%; capture bootstrap 95% 56.7-84.9% vs 28.6-74.8%), 78.5% at 1%,
79.5% at 2%; pooled benign FPR 2.87% / 3.35% / 4.09% (E2 alone 2.6%). At B=0.5% every held-out benign site passes
except CTU-Normal-21: 6.03% vs 5.003% for E2 alone (FM adds 1.03 points). At 1% Normal-07 (6.05%) and Normal-21 fail,
at 2% also home (5.54%) and others. FM adds about 1-2x its budget on held-out sites (calibration drift). Big held-out
gains: Mansabo 1.0% to 68.7%, XMRig 0.1% to 97.7%, WebCompanion 1.2% to 53.1%, Dridex 3.8% to 56.9%, NSIS 10.8% to 79.3%;
no gain on Simda, Hancitor, BitcoinMiner. Run 1 kept as `zero_day_r8_design_run1.json`. The R8 test set was NOT
converted or scored.

**R8 design amendment 2 (29 Dec 2026, after run 1, seen data only, before any test conversion).** The budget grid is
extended downward with 0.1% and 0.2% (the grid R6/R7 already used started at 0.2%); nothing else changes: same folds,
same rule (every held-out benign site under 5%, or not above E2 where E2 is at or over 5%), same choice (highest pooled
held-out malware recall). This is a second look at seen data and is reported as such; if no budget passes, R8 fails at
design and the test set stays unscored.

## R8 outcome (29 Dec 2026): the design rule rejects every budget in both runs; the R8 test set was not scored

Run 2 (budgets 0.1%, 0.2%, 0.5%, 1%, 2%; held-out sets): pooled malware flows with E2+FM 69.6 / 71.3 / 73.7 / 78.5 /
79.5% vs 59.5% for E2 alone (capture mean 66.9-77.6% vs 49.8%); pooled benign FPR 2.45-4.09%. Even at 0.1% FM adds 0.5
points on CTU-Normal-21 (5.51% vs 5.003% for E2 alone), so no budget is allowed. CTU-Normal-21 is the one seen benign
site where the live rule itself is above 5%.
- What it shows: training on many seen families clearly helps on held-out sets of OTHER families (Mansabo, XMRig,
  WebCompanion, Dridex, NSIS, Sathurbot), but every budget costs some false alarms on every network, and the rule allows
  none where the live rule is already over 5%. Simda, Hancitor and BitcoinMiner stay unseen by FM.
- No third look: amending again after two runs would be tuning on the design result. R8 is recorded as failed at design.
- The R8 test captures (262, 264-1, 270, 274, Normal-22, Normal-32) were being downloaded (SHA-256 written to sha256.json as each finished) but were never
  converted or scored; they remain unseen and may serve as the next round's test set, re-pre-registered with that
  round's design frozen first (as R7 reused R6's).
- The final FM was trained in neither run (it is only trained when a budget is chosen). Nothing goes live.

## R9 pre-registration (written 29 Dec 2026, before any R9 design run; the R8 test set is still unconverted)

**New idea class: host corroboration of the multi-family flow model.** R8 showed that FM finds families the live rule
misses on held-out sets, but its scattered single-flow false alarms push one network (CTU-Normal-21) up at every budget.
Malware repeats itself on its host; most benign false alarms are isolated. R9 counts an FM alert only when its host
repeats it.
- FM: exactly the R8 recipe (features, XGBoost settings, seed 20261229, 30,000-flow cap, equal capture weights, same
  training data, per-site thresholds at budget B; malware captures use the median Normal threshold; owner uses the
  higher of lab and home TRAIN-half thresholds).
- **FMc(B, k):** an FM flow alert from source address h at time t counts only if h has at least k FM flow alerts in the
  30 minutes up to t (causal, the flow itself included). k from {3, 10, 30}, B from {0.5%, 1%, 2%, 5%}: 12 settings.
  FMc alerts do not feed the E2 escalation.
- Design (`zero_day_r9_table.py design`, SEEN data only): the R8 leave-one-SET-out folds (R2b, R3, R4, R5, R6, owner),
  the R8 rule (every held-out benign site under 5% flow FPR with E2+FMc, or not above E2 alone where E2 is at or over
  5%), chosen = highest pooled held-out malware recall (tie: lower pooled FPR), capture-clustered bootstrap 95%
  intervals. **One run, no amendment:** if no setting passes, R9 fails at design and the test set stays unscored.
  The final FM is trained once on all design data, its SHA-256 written, and frozen with the chosen (B, k).
- Known limits stated now: corroboration delays the first alert until k alerts exist; a quiet malware host with few
  flows (Hancitor, Simda) cannot be helped by it; FM keeps the R8 risk of learning the lab.

**R9 final test data:** the R8 test set, unchanged and still never converted or scored: Stratosphere 262 Sennoma,
264-1 Emotet, 270 WannaCry, 274 Razy, CTU-Normal-22, CTU-Normal-32, with the R8 labels, checks and Java setting.
**Metrics:** as R8, variants no escalation, E2, E2+SB (R7 frozen), E2+FMc, E2+SB+FMc. Finish line and live-switch rule
unchanged.

## R9 outcome (29 Dec 2026): the design rule rejects all 12 settings in the single run; the test set was not scored

Held-out sets (leave-one-SET-out), E2+FMc vs E2 alone (59.5% malware flows, capture mean 49.8%):
- B=0.5%: k=3 73.2% (FPR 2.80%), k=10 72.9% (2.77%), k=30 69.5% (2.63%); worst site CTU-Normal-21 5.72 / 5.59 / 5.28%
  against 5.003% for E2 alone.
- B=1%: 77.8 / 77.4 / 74.4%, worst Normal-07 6.05 / 5.82% or Normal-21 5.54%.
- B=2%: 78.6 / 77.9 / 74.8%, worst Normal-07 about 12-13%. B=5%: 84.6 / 83.1 / 78.7%, owner lab about 35%.
Host corroboration removes some isolated false alarms (Normal-21 5.72% to 5.28% as k rises at B=0.5%) but not all:
benign hosts there repeat their FM alerts too. No amendment (pre-registered). R9 fails at design; the R8 test set
stays unconverted and unseen.

What R8 and R9 together show: a flow model trained on many seen families adds 10-25 points of held-out malware recall,
but always adds some false alarms; CTU-Normal-21, where the live rule alone is already 5.003%, rejects any addition.
Under the current rule, an added detector can only pass if it adds no false alarm at all on such a network.

## R10 pre-registration (written 29 Dec 2026, before any R10 design run; the R8 test set is still unconverted)

**New idea class: replace, do not add.** R8 and R9 added a multi-family flow model (FM) on top of the live rule, so
every setting could only raise false alarms, and CTU-Normal-21 (live rule alone 5.003%) rejects any rise. R10 puts FM
IN PLACE OF v11m inside the live rule: base = FM alert OR beacon v2 alert; low = FM at the 20% low budget OR beacon v2
low; then the same E2 escalation (k=20 base alerts in 30 min, share >= 30%, 2 h hold), per site, exactly as the live
rule does with v11m. Because v11m's alerts are removed, total alerts can fall as well as rise.
- FM: exactly the R8 recipe and training data; per-site thresholds (Normal sites from their first 25%; malware
  captures use the median of their set's Normal thresholds; owner the higher of lab and home TRAIN-half thresholds).
  Beacon v2 and all E2 settings unchanged (live budgets).
- Grid: FM base budget B from {0.2%, 0.5%, 1%} (v11m's live budget is 1%). Variant **R10 = E2 with FM instead of
  v11m**, compared with E2 (live, v11m).
- Design (`zero_day_r10_table.py design`, SEEN data only): the R8 leave-one-SET-out folds and rule (every held-out
  benign site under 5% flow FPR, or not above the live rule where the live rule is at or over 5%), chosen = highest
  pooled held-out malware recall. **One run, no amendment;** if nothing passes, R10 fails at design and the test set
  stays unscored. Final FM trained once on all design data, SHA-256 written, frozen.
- Known limits now: losing v11m may lose CICIDS-like attacks (the owner lab steps A1-A5 must still be caught at test,
  as always); FM keeps the R8 risk of learning the lab.

**R10 final test data:** the R8 test set, unchanged and still never converted or scored, with the R8 labels, checks
and Java setting. **Metrics:** as R8; variants no escalation, E2 (live), E2+SB (R7 frozen), R10, R10+SB.

**R10 design (29 Dec 2026, single run, seen data only): B=0.5% chosen.** Held-out sets (leave-one-SET-out), R10 vs the
live rule recomputed on the same flows:

| B | Allowed | Malware flows R10 vs E2 | Capture mean R10 vs E2 | Benign FPR R10 vs E2 | Worst site |
|---|---|---|---|---|---|
| 0.2% | yes | 84.0% vs 59.5% | 76.0% vs 49.8% | 1.30% vs 2.28% | Normal-07 3.21% |
| 0.5% | yes (chosen) | 84.5% vs 59.5% | 77.0% vs 49.8% | 1.61% vs 2.28% | Normal-07 4.08% (E2 2.66%) |
| 1% | no | 84.8% vs 59.5% | 78.0% vs 49.8% | 2.11% vs 2.28% | Normal-07 5.41% |

Capture bootstrap 95% at 0.5%: malware 58.5-96.9% (E2 28.6-74.8%), benign FPR 1.35-1.87%. Replacing v11m LOWERS the
pooled false alarms and CTU-Normal-21 is no longer the worst site. Losses stated now: Dynamer falls from 91.2% (E2) to
0.6% (v11m caught it, FM does not); Simda (0.06%), Hancitor (0.3%) and BitcoinMiner (3.1%) stay missed. Final FM trained
once on all design data: `_r10_cache/final_fm.pkl`, SHA-256 d0a18f0425ff020cc35b6317c037d016b37b6ae5f2418d62716104be72afe040.
The R8 test set is still unconverted; it is converted and scored once next (`zero_day_r6_supervisor.py r10`).

## R10 outcome (29 Dec 2026): the unseen R8 test set, converted and scored ONCE with the frozen design

Test set: Sennoma (668 malware flows), Emotet (109,002), WannaCry (2,338), Razy (7,069); CTU-Normal-22 (106,739 benign
flows) and CTU-Normal-32 (87,685); plus the owner TEST halves. Java 1200m heap, as pre-registered.

| Variant | Malware flows (capture bootstrap 95%) | Mean over captures | Sennoma / Emotet / WannaCry / Razy | Normal FPR (95%) | Normal hosts with any alert | Owner FPR (lab / home) | Lab steps |
|---|---|---|---|---|---|---|---|
| E2 (live rule) | 0.06% (0.01-1.9) | 0.9% | 1.3 / 0.005 / 2.1 / 0.17% | 2.26% (1.67-2.96) | 421 of 1770 | 3.84% (3.81 / 6.08) | A1, A2c, A3, A4, A5 |
| E2+SB (R7) | 1.66% (0.1-57.3) | 20.8% | 9.4 / 0.05 / 71.0 / 2.9% | 2.26% | 421 | 3.84% | all five |
| **R10** | **25.4% (19.9-85.4)** | **38.9%** | 24.3 / 21.3 / 18.6 / 91.2% | **1.73% (1.19-2.37)** | **152** | **2.52% (2.48 / 5.27)** | **A3, A4, A5 only** |
| R10+SB | 26.8% (21.4-89.8) | 56.5% | 29.8 / 21.4 / 83.3 / 91.7% | 1.73% | 152 | 2.52% | A3, A4, A5 only |

All four infected hosts are alerted under every variant (Wilson 95% 51-100%, n=4).

What this shows, stated plainly:
- On four malware families never seen in any round, R10 lifts malware-flow recall from 0.06% to 25.4% (capture mean
  0.9% to 38.9%) while LOWERING false alarms on both unseen normal networks (2.26% to 1.73%) and on the owner network
  (3.84% to 2.52%), with far fewer benign hosts alerted (421 to 152).
- **R10 misses lab steps A1 and A2c**, which the live rule catches (v11m caught them). The pre-registration requires
  A1-A5 at test, so **R10 does not meet the live-switch condition and is NOT switched live.**
- Still far from the finish line (> 95% recall): 25.4% pooled, dominated by Emotet (109k flows, 21.3%).
- The owner home capture stays above 5% under every variant (R10 5.27%, live 6.08%; 884 flows, small).
- Minutes to first alert are 0 for R10 because FM alerts single flows from the capture start; this is not a timing claim
  about the malware's first action.

Next idea class this points to (for a new pre-registration, not an amendment): keep v11m only for the CICIDS-style
attacks that FM misses (A1/A2c) without adding back its false alarms, e.g. v11m at a much lower budget beside FM.

## R11: see ZERO_DAY_R11_PREREG.md (TLS client fingerprint novelty per host), written 1 Jan 2027 before any R11 download or run.

## R12: see ZERO_DAY_R12_PREREG.md, written 2 Jan 2027 before any R12 run.
