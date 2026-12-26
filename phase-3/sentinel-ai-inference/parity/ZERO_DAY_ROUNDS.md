# Zero-day rounds: pre-registration and ledger

Rule (owner, 26 Dec 2026): rounds continue until, on UNSEEN data, botnet recall is above 95% AND false alarms are below
5%. The owner's own network must also stay below 5% false alarms and keep catching lab steps A1-A5.

Rules for every round:
- Each round has its own final test recording, fixed and committed here BEFORE any design or training for the round.
- Nothing is tuned on that recording, and its scores are not looked at before the end of the round.
- After the round the recording counts as "seen", and later rounds may use it for training or design.
- Each round needs a new idea. After two rounds in a row with no gain on the unseen set, stop and report.
- The live decider (v11j) is switched only after a report to the coordinator, and only if the new model is better on
  both the owner's network and the unseen set.

## Ledger

| Round | Final test set | Committed before training | Result on the final set |
|---|---|---|---|
| R1 (25 Dec) | CSE-CIC-IDS2018 Friday-02-03 Bot day, 14 hosts | no (chosen in the same session; nothing tuned on it) | v11j 99.5% C2 flows / 6.9% FPR; v11u 99.6% / 11.9%; beacon v1 0% / 6.9%. Not met. Now SEEN. |
| R2 (26 Dec) | CTU-13 scenarios 5, 7, 11 (below) | yes (bd0d394) | INVALID test: the captures are truncated to packet headers (about 51 of 857 bytes per packet kept), so every payload-byte feature is 0 in all flows. No model result; not counted as a no-gain round. Now SEEN. |
| R2b (26 Dec) | full CTU-13 bot pcaps (scenarios 1, 6, 8) + CTU-Normal-20/24/26 (below) | yes (835b01d) | Not met. v11j 27.2% bot flows / 0.38% FPR (fixed). Best within 5% FPR: v11u+beacon v2, per-site, 47.2% / 2.58% (owner 2.90%, A1-A5); v11m+beacon v2, per-site, 47.2% / 2.49% (owner 3.43%). All 3 infected hosts are flagged by every candidate. Gain over R1's best on an unseen set: yes (recall +20 points at <5% FPR). Now SEEN. |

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
