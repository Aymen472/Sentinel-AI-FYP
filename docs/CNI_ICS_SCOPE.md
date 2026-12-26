# What "CNI" means in Sentinel-AI (scope note, 2026-12-19)

Sentinel-AI monitors the **IT side** of a critical-infrastructure operator. It does not monitor industrial control
equipment.

| Area | Status | Where |
|---|---|---|
| Network flow attacks (DoS, port scan, brute force, web, botnet) | Covered. Trained on CICIDS2017 office/server traffic | Phase 2, Phase 3 |
| Windows hosts and insider behaviour | Covered | Phase 4 |
| NIST CSF 2.0 / ISO 27001 evidence | Covered for this lab setup. Not a certification | Phase 5 |
| ATT&CK for ICS technique names on network alerts | Labels only, for context | `phase-3/sentinel-ai-inference/mitre_attack.py` |
| Modbus, DNP3 or other industrial protocol content | **Not covered.** The models use flow statistics and never read function codes or register values | - |
| PLC, HMI, sensor or process data | **Not covered** | - |
| IEC 62443 | **Not covered** | - |

The Phase 2 and Phase 4 models were not trained on any ICS/OT traffic.

## ICS check (2026-12-19)
The frozen Phase 2 model was run, without any training, on 8 public Modbus/TCP captures (Lemay & Fernandez, CSET 2016):
23,318 flows, only 20 of them malicious. Report: `phase-3/sentinel-ai-inference/reports/ics_modbus_zero_shot.json`.

| Setting | Attacks caught | False alerts |
|---|---|---|
| Normal threshold | 20 of 20 | 23,065 of 23,298 normal flows (99.0%) |
| Threshold set from three attack-free captures, tested on the other five | 6 of 20 | 7 of 2,435 normal flows (0.29%) |

- With the normal threshold the model flags almost everything, so "20 of 20" is **not** a detection result.
- The second row was decided after seeing the first. The lab is simulated and 20 malicious flows is a very small number.
- Conclusion: the current model is **not usable on Modbus networks**. It would need training data from such a network.

## Safe sentence for the viva
"Sentinel-AI protects the IT network and the staff computers of a CNI organisation. We tested the model on public
Modbus traffic: it raised false alerts on 99% of normal flows, so industrial protocols are outside the current scope and
need their own training data."

## Update (2026-12-26, research only, not live)
A separate Modbus detector was built and tested on eight public laboratory data sets:
`research/modbus-detector/REPORT.md`. It is not part of the live system, so the table above still describes the product.
Site rules caught most attacks that came from new devices. The ML part did not transfer to new laboratories. In a blind test on
one unseen laboratory the frozen detector caught only 4 of 27 man-in-the-middle flows.

Version 3 (`research/modbus-detector/v3/REPORT_V3.md`) reads packets directly. In a blind test on a distribution-grid laboratory it
flagged 964 of 966 ten-second attack windows, but also 149 of 262 normal ones after 30 minutes of learning. It is still not live.

Version 3.2 (`research/modbus-detector/v3_2/REPORT_V3_2.md`) reduces false alerts. On an unseen day of a real factory cell, 86 of 3,788
normal windows (2.27%) raised an urgent alert, in 4 incidents. Attacks on ordinary computers in that factory gave only review items,
because the detector watches the control traffic. It is still not live.

Version 3.4 (`research/modbus-detector/v3_4/REPORT_V3_4.md`) also raises urgent alerts for attacks on ordinary computers in an industrial network.
Blind tests: 91 of 106 attack windows of an emulated Sandworm attack (version 3.2: 0), and 5 of 46,870 windows on 130 quiet hours of an
S7 laboratory. It is still not live. The report lists what a live connection would need.
