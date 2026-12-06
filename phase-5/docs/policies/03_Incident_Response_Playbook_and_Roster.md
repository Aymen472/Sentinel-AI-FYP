# Sentinel-AI CNI Prototype — Incident Response Playbook & SOC Roster
**Covers:** `RS.MA-01`, `RS.CO-02` | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Incident Response Workflow (`RS.MA-01`)
1. **Detect & Triage:** Alerts surface in real time in Phase 6 Unified Threat Feed (`http://127.0.0.1:8080`) and Kibana (`http://localhost:5601`).
2. **Verify Source:** Distinguish `LIVE_ELK` (`DESKTOP-839O98J` Winlogbeat Security `4625` / UEBA) from `REPLAY_TEST` (`sentinel.test_run: true`).
3. **Contain:** Isolate offending host/user account, review `sentinel.reasons`, export executive PDF report (`/report/pdf`).
4. **Eradicate & Recover:** Follow `04_Backup_DR_and_RTO_Policy.md`, verify cluster health, and re-run `verify_all_phases.ps1`.

## 2. Designated FYP SOC & IR Roster (`RS.CO-02`)
- **Primary SOC & Platform Lead:** CNI Server Operator (`DESKTOP-839O98J\IT STOCK`) — Docker ELK, Winlogbeat, Compliance & Dashboard oversight.
- **Secondary Responders (FYP Team):** Phase 1/2/3 AI & Telemetry Maintainers (escalation via team channels during lab demos and testing exercises).
