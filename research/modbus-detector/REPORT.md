# Modbus attack detector for industrial networks: research result

> This report covers version 2. The improved version 3 and its two blind tests are in `v3/REPORT_V3.md`.

**Status:** research branch only. Not merged to main, not connected to the live system, not evidence of protection at a real plant.
All data are public recordings from laboratories and simulations. No real power-plant traffic was available.

## 1. Answer in short

1. A simple list of what is normal at the site (hosts, host pairs, services, function codes, registers) plus a Modbus format
   check does most of the work. With an attack-free learning period it caught 99.6 to 100% of attack flows in six of the
   seven attack sets used during development. In one of them (AegisOT) it also raised false alerts on 84% of normal flows.
2. The machine-learning model works in the laboratories it was trained in and **does not transfer to other laboratories**.
3. In a sealed test on a laboratory never used before (ELEGANT), the frozen detector was **weak**: it caught 4 of 27
   man-in-the-middle flows (15%), the same number as v4 with a site threshold.
4. The cause of the missed floods was the flow exporter: it writes no flow for a one-packet connection. A packet-level check
   added afterwards sees these floods and the man-in-the-middle attacks. Because it was added after the test, its ELEGANT
   numbers are not blind.
5. The frozen Phase 2 model (v4) is not usable on Modbus networks. At its normal threshold it raises false alerts on 78 to
   100% of normal flows. With a site threshold the false alerts mostly disappear, and so does nearly all detection.

## 2. What was built

| Layer | What it checks | Needs training? |
|---|---|---|
| Allow-list | Host, host pair, service, function code or register not seen in the learning period | No, only attack-free traffic of the site |
| Protocol check | Wrong Modbus length, several messages in one segment, more answers than questions | No |
| ML model | LightGBM, 101 inputs, compared with the site's own normal behaviour | Yes: CIC Modbus 2023 and Coimbra |
| Packet guard (added after the sealed test) | Sender IP never seen, or a known IP on a different network card | No |

IP addresses, ports, TTL and TCP window sizes are not inputs of the ML model. Code: `modbus_detector.py`, `site_baseline.py`.

## 3. Data and split

Whole captures were assigned to training, validation or test before training. No capture is in two of these groups. The
learning period of five test captures is an earlier part of the same capture, and that part is not scored.

| Data set | Used for | Terms |
|---|---|---|
| CIC Modbus 2023 | training, validation, test | CIC terms, citation required |
| Coimbra Modbus/TCP SCADA (CRITIS 2018) | training, validation, test | CC BY 3.0 |
| AegisOT | test | CC BY-NC-SA 4.0 |
| Cyber4OT | test | CC BY-NC 4.0 |
| ICS-Flow (ICSSIM) | test | CC BY-NC-SA 4.0 |
| Lemay and Fernandez (CSET 2016) | test | public GitHub repository |
| Zero-SWARM, normal traffic only | test | CC BY 4.0 |
| ELEGANT (doi 10.21227/mewp-g646) | sealed final test | CC BY 4.0 |

Flows come from the official CICFlowMeter source. The only change is that timestamps are printed in microseconds.

## 4. Test captures, per laboratory

"Caught" and "false alerts" are shares of flows. v4 (site) is v4 with a threshold taken from the same learning period.

| Laboratory | Attack flows | Normal flows | v4 normal: caught / false | v4 (site): caught / false | Rules only: caught / false | Rules + ML: caught / false |
|---|---|---|---|---|---|---|
| CIC, control station or outsider attacks | 44,319 | 461,967 | 95.4% / 99.9% | 9.0% / 0.70% | 100.0% / 0.00% | 100.0% / 0.90% |
| CIC, compromised field device | 73 | 100,000 | 100% / 99.9% | 0% / 0.29% | 65.8% / 0.00% | 78.1% / 1.91% |
| Coimbra | 181,861 | 152,564 | 86.9% / 77.6% | 0% / 0.60% | 100% / 0.01% | 100% / 0.34% |
| AegisOT (new laboratory) | 7,797 | 15,964 | 98.8% / 99.6% | 0% / 0.16% | 100% / **83.6%** | 100% / **83.7%** |
| Cyber4OT (new laboratory) | 251,710 | 1,486 | 71.1% / 98.4% | 0.02% / 0% | 99.6% / 1.01% | 99.6% / 1.01% |
| ICS-Flow (new laboratory) | 22,960 | 210 | 100% / 100% | 0.00% / 4.29% | 99.6% / 0.48% | 99.6% / 0.48% |
| Lemay (new laboratory) | 23 | 2,432 | 100% / 100% | 26.1% / 0.29% | 100% / 0.08% | 100% / 0.49% |

Percentages are rounded. In the first row, one attack flow of 44,319 was missed and the rules raised four false alerts.
Four attack-free captures (three Lemay layouts and Zero-SWARM) gave 0.66 to 4.21% false alerts with ML and 0.08 to 1.51%
without it.

**These averages hide weak attack types.** Large scans and floods dominate the flow counts. In ICS-Flow the detector caught
16% of the IP scans, 20% of the man-in-the-middle flows and 32% of the replays. In the compromised field
device case it caught 2 of 14 false-data flows and 7 of 11 delayed responses. See `results/by_attack_type.csv` (allow-list and
ML; the protocol check adds a little).

**AegisOT false alerts.** They all come from one host, 192.168.0.111, which opens a large number of identical connections and
does not appear in the normal captures. The data set does not label it as an attack, so it is counted as false.

**What the ML model adds.** Outside the two training laboratories it added almost no detection and some extra false alerts.
Its value was in the compromised field device case (65.8% to 78.1%), at a cost of 1.91% false alerts. When a whole laboratory
was left out of training, its results were very uneven (`results/leave_one_lab_out.csv`).

## 5. Sealed test on ELEGANT

The detector, thresholds and hashes were frozen and the test plan was written before scoring (`results/frozen_before_elegant.txt`,
`results/elegant_plan.txt`). It was scored once.

| Part | Frozen detector | v4 normal | v4 (site) |
|---|---|---|---|
| Man-in-the-middle flows caught | **4 of 27** | 27 of 27 | 4 of 27 |
| False alerts, same PLC, normal traffic | 1 of 46 | 46 of 46 | 0 of 46 |
| Floods from spoofed internet addresses | **no flow exported** | no flow exported | no flow exported |
| Alerts on flows labelled normal, single-PLC floods | 125 of 223 | 223 of 223 | 17 of 223 |
| Alerts on flows labelled normal, multi-PLC floods | 41 of 70 | 61 of 70 | 26 of 70 |

- The flood captures contain hundreds of thousands of one-packet connections, and CICFlowMeter wrote no flow for them. Every flow-based
  model has this blind spot when it uses this exporter.
- The planned label treated all of 192.168.0.0/16 as normal. 51 flows were in fact flood packets whose random sender fell in
  that range. After correcting this, all 51 are caught, and 81 of 179 (single) and 34 of 63 (multi) normal flows raise alerts.
- All 81 alerts in the single-PLC captures fall during a flood or within one minute after it, when normal connections are
  disturbed. In the multi-PLC captures 14 alerts also occur in quiet periods. The learning period there was under four minutes, which is
  too short to see everything that is normal.

## 6. Packet guard, added after the sealed test

It has two rules and no adjustable number. Its plan (`results/guard_plan.txt`) was written before the Coimbra
man-in-the-middle and ping-flood captures were opened. Scores are per 10-second window.

| Traffic | Attack windows flagged | Normal windows flagged |
|---|---|---|
| ELEGANT (not blind) | 339 of 339 | 0 of 1,189 |
| Coimbra man-in-the-middle (fresh data) | 735 of 735 | 0 of 9,886 |
| Coimbra ping floods (fresh data) | 7,644 of 7,644 | 3,966 of 41,497 (9.6%) |
| Coimbra other floods | 4,012 of 4,012 | 3,961 of 59,709 (6.6%) |
| CIC, normal traffic and outsider attack | 51 of 51 | 0 of 27,002 |
| ICS-Flow | 215 of 215 | 0 of 444 |

- **The 100% values are close to guaranteed by construction.** In these captures the attack is identified by the attacker's
  network card or address, and that is also what the guard looks at. The false-alert column is the informative one.
- The Coimbra false alerts come from other machines in that laboratory which were not present in the learning period.
- An attacker who copies the MAC address, or who controls a machine that is already allowed, is not seen by this check.

## 7. Leakage checks

- Training, validation and test share no capture and no identical file content (`results/leakage_checks.txt`).
- With shuffled training labels, the ability to separate attacks collapses: AUC falls from 0.97-1.00 to 0.16-0.61 over three
  repeats. With real labels it is 1.00 (CIC), 0.97 (field device) and 1.00 (Coimbra).
- `experiments/check_module.py` confirms that `modbus_detector.py` gives the same alerts as the experiment scripts on all sets.

## 8. What must be said with these numbers

1. The second version (allow-list and protocol layers), some label corrections and the learning periods of Zero-SWARM and three
   Lemay captures were decided **after** results on the test laboratories were seen. Only ELEGANT was a blind test.
2. In nearly all sets the attacker is a new device with a new address. This flatters an allow-list. The realistic hard case is
   an attacker on an allowed machine: 65.8% without ML and 78.1% with ML.
3. The learning period must be free of attacks. Any legitimate new device raises an alert until it is added.
4. Some groups are very small: 23 attack flows in Lemay, 73 in the field device case, 27 in ELEGANT; 210 normal flows in ICS-Flow
   and 152 in Zero-SWARM.
5. CIC traffic of 21 March was not scored because its published attack log lost the hour of each event. ICS-Flow port scans were
   thinned. Zero-SWARM attack captures have no labels and were not used. ELEGANT folders with more than ten files were sampled
   (first three and last three files).
6. The earlier check in `docs/CNI_ICS_SCOPE.md` counted 20 malicious Lemay flows. This one counts 23 because packets are matched
   to flows with exact microsecond times.

## 9. Recommendation

Do not present this as "AI that protects a power plant". A correct statement is: "We built and tested a research detector for
Modbus traffic on eight public laboratory data sets. Site rules caught most attacks from new devices. The ML model did not
transfer to new laboratories, and a blind test showed a serious weakness, which we traced to the flow exporter."

If it is ever connected live, connect the allow-list, protocol check and packet guard first, and keep the ML score as information only.
