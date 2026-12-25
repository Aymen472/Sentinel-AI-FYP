# Zero-day study, 25-26 Dec 2026: beacon detector and v11u ("your network's normal")

**Status: research. Nothing here is deployed.** The live network decider stays v11j java5; frozen v4 remains the
second opinion. The frozen Phase 2 and Phase 4 models were only hashed (unchanged after training).

## What was built

1. **`beacon_detector.py`** (Phase 3, 6 unit tests in `tests/test_beacon_detector.py`). It scores host behaviour, not
   single flows. For each (source, destination, port, protocol) channel in 30-minute windows that slide by 15 minutes,
   with at least 6 flows, it uses a RITA-style regularity score from 0 to 1:
   - timing: skew and spread of the gaps between flows, plus the number of flows;
   - size: skew and spread of the bytes per flow, plus how small the flows are.
   A host's score is its highest channel score.
   - **"infra" variant:** multicast and broadcast destinations, and DNS or NTP to a private resolver, are excluded.
     Nothing else is allow-listed.
   - **Threshold:** set on benign data only: CICIDS2017 Mon-Thu Java flows plus the TRAIN half of the owner's
     captures. It is the highest per-source score that 1% (op1) or 5% (op5) of benign host-windows exceed.
2. **v11u** (`phase-2/sentinel-ai-ml/train_v11u_live.py`, run `runs/cicids_v11u_live`). It is the v11n recipe (Java
   flows, Monday to Thursday) plus 56,454 BENIGN flows from the TRAIN half of the owner's 21 Dec lab and 23 Dec home
   captures; another 14,176 owner flows are used for validation.
   - Halves are split by time at the median start time of the benign flows (`zero_day_sets.py`). Attacker flows and
     the later halves are never used.
   - op1 is the higher of two thresholds that give 1% FPR: one on CICIDS validation (0.0424) and one on owner
     validation (0.2014). It came out at **0.2014**, set by the owner traffic.
3. **Independent Botnet test set: CSE-CIC-IDS2018, Friday 02-03-2018** (`cse2018_bot_fetch.py`).
   - 14 host pcaps from the public AWS bucket, CRC-checked: the 10 Bot victims named in the dataset documentation and
     4 hosts that are not on that list.
   - Converted with Java CICFlowMeter 98a5eba (Docker, offline, heap 2 GB).
   - Labels: flows to or from the Bot controller 18.219.211.138 count as attack (286,363 C2 flows); all other flows
     count as benign (145,612).
   - Nothing was tuned on this set.

Runner: `zero_day_supervisor.py` (resumable, windowless). Numbers: `zero_day_table.json` / `.md`, `beacon_eval.json`,
`zero_day_cse18_hosts.json`.

## Results (same flows for every model; beacon = infra variant, op5)

| Model | Owner held-out FPR (lab+home) | Lab steps caught | Friday FPR | Friday DDoS | Friday Botnet (seen) | CSE-2018 Bot C2 flows | CSE-2018 FPR |
|---|---|---|---|---|---|---|---|
| v11j (live) | 4.11% (2,974/72,299) | A1, A2c, A3, A5 | 0.72% | 94.88% | 99.86% | 99.52% | 6.91% |
| v11n | 83.52% | A1-A5 | 1.84% | 100.00% | 8.83% | 99.95% | 45.55% |
| **v11u** | **1.53%** (1,108/72,299) | **A1, A2c, A3, A4, A5** | **0.35%** | 99.997% | **0.0%** | 99.61% | **11.87%** |
| beacon | 0.0% | A5 | 0.94% | 0.0% | 64.27% | **0.0%** | 6.86% |
| v11j + beacon | 4.11% | A1, A2c, A3, A5 | 1.65% | 94.88% | 100% | 99.52% | 11.54% |
| v11u + beacon | 1.53% | A1-A5 | 1.27% | 99.997% | 64.27% | 99.61% | 14.97% |

Notes on the columns:

- **Owner held-out FPR** covers the later halves of the lab and home captures: 71,416 lab flows plus 883 home flows.
  - On the home half alone: v11j 1.13% [0.62, 2.07] (10/883), v11u 0.68% [0.31, 1.48] (6/883), v11n 35.7%.
- **Friday Botnet is not independent.** That day was studied many times, and v11j's all-days bundle was trained on it.
- **In CSE-2018 every flow model alerts on all 10 infected hosts, and also on all 4 hosts not on the victim list.**
  The host column therefore separates nothing, so it is left out above.
  - Flow false alarms on the 4 hosts not on the victim list: v11j 7.2%, v11u 16.6%, beacon 7.5%
    (`zero_day_cse18_hosts.json`).

## Honest reading

- **v11u fixes the problem it was built for, on the owner's own network.** On the later, held-out half it gives 1.5%
  false alarms against 4.1% for v11j, and on CICIDS Friday 0.35% against 0.72%. It catches all 5 lab steps,
  including A4 (SMB wrong password), which v11j misses.
  - Caveat: the lab held-out half is the same day and the same Wi-Fi as its training half. This is a time split, not a
    new network.
- **v11u does not travel.** On another network (CSE-2018) its false alarms rise to 11.9%, against 6.9% for v11j. It
  still misses the unseen CICIDS Botnet completely (0/736). Learning "your normal" made it more local, not better at
  unseen attacks in general.
- **The beacon detector did not work on the independent Botnet test: 0 of 286,363 C2 flows.** It caught 64% of the
  (already seen) Friday CICIDS Botnet flows, on all 5 Botnet hosts.
  - Why it failed: the CSE-2018 bot connects every 0-1 s and its byte counts are bimodal (0 and about 455 bytes). With
    Java's 1-second timestamps, that does not look regular under the gap/size score. The best C2 channel scored 0.93;
    the op5 threshold is 0.983.
  - The design was not changed after this result: changing it now would be tuning on the test set.
- **op1 does not exist for the beacon detector.** More than 1% of benign CICIDS host-windows are "perfect beacons"
  (score 1.0). All are external web/ad hosts on port 80/443 that poll regularly. Without domain names (no DNS data in
  the flows) they cannot be told apart from C2.
- **Surprise:** v11j, v11n and v11u catch 99.5-99.95% of the CSE-2018 C2 flows, although v11n and v11u never saw a
  Botnet. They do so with false alarms of 6.9-45.6% on that network, so the target (above 95% detection, below 5% FPR)
  is not met on CSE-2018 by any model.

## Recommendation

**No switch.** v11j stays the live decider.

- v11u is better on the owner's own network but worse on a new one. Making it live would raise false alarms on any
  network it has not learned.
- The beacon detector is not ready. On the independent test it detects nothing.

Useful next steps, not done here:
- run v11u only as a shadow next to v11j on the live path, and compare over a week of the owner's traffic;
- for beaconing, use DNS names and longer windows (hours), which needs the Zeek/DNS logs the flows do not carry.

## Limits

1. CSE-2018 labels come from the controller IP only. Every flow to or from 18.219.211.138 on that day is counted as
   Bot.
2. The 4 "benign" CSE hosts are hosts that the documentation does not list as victims. This is not a guarantee that
   they are clean.
3. The owner benign data is small for the home network: 884 training flows and 883 held-out flows, with only 18 and 5
   host-windows. That is why the home source's beacon threshold is its maximum score.
4. The lab capture had other users on the Wi-Fi. All their flows are treated as benign.
