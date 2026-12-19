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

## ICS check
A small test of the frozen Phase 2 model on public Modbus/TCP captures is planned. **It has not been run, so there is
no ICS detection number to quote.**

## Safe sentence for the viva
"Sentinel-AI protects the IT network and the staff computers of a CNI organisation. Industrial protocols such as Modbus
are outside the current detection scope and are the next step."
