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
| R2 (26 Dec) | CTU-13 scenarios 5, 7, 11 (below) | yes (this commit) | pending |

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
