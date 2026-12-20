# Sentinel-AI CNI Prototype — Access, Endpoint, Physical & Awareness Checklist
**Covers:** `PR.AA-01`, `PR.AA-03`, `A.5.19`, `A.6.1`, `A.6.3`, `A.7.2`, `A.7.13`, `A.8.7` | **Review Date:** `2026-12-03`

| Control | Status | Verification Notes on `DESKTOP-839O98J` (2026-12-03) |
|---|---|---|
| **`A.8.7` Malware Protection** | **Compliant** | Live `Get-MpComputerStatus` on `DESKTOP-839O98J` verified: `AntivirusEnabled=True`, `RealTimeProtectionEnabled=True`, `AntispywareEnabled=True`. |
| **`PR.AA-01` Password Policy** | **Compliant** | Elastic HTTP Basic Auth (`401` enforced) and `.env` isolation verified; Windows minimum password length is `12` (`net accounts`, verified 2026-12-20). Known limit: local prototype password must be rotated to enterprise complexity/AD policy before production. |
| **`PR.AA-03` MFA Enabled** | **Partially compliant** | Since 2026-12-06 web access to the dashboard and Kibana needs password + TOTP. Not covered: Elasticsearch API 9200, Windows logon, Phase 5 API 8002, local loopback access. |
| **`A.5.19` Supplier Security** | **Partially compliant** | Core software stack pinned (`Elastic 9.5.2`, `Winlogbeat 9.5.2`, `Python 3.9.13` lockfiles); formal vendor SLA & SBOM register remains pending. |
| **`A.6.1` Background Verification** | **Not applicable** | Academic FYP research lab operated by enrolled university team; formal HR pre-employment screening is out of scope. |
| **`A.6.3` Security Awareness** | **Partially compliant** | Team handover guides, viva Q&A, and `.env`/secret-handling rules documented across Phases 1–7; formal annual LMS training records not applicable to lab. |
| **`A.7.2` Physical Entry Controls** | **Partially compliant** | Windows workstation screen lock & OS credentials active on `DESKTOP-839O98J`; enterprise data-center badge/CCTV logs do not apply in personal laptop testbed. |
| **`A.7.13` Equipment Maintenance** | **Partially compliant** | Workstation OS updates active (`Windows 11 Pro 22631`); formal ITAD/media sanitization log required only for enterprise deployment. |

## Planned owner actions (future work, decided 2026-12-19)

These stay `Partially compliant` until they are done and evidenced:

| Control | Gap today | Planned action |
|---|---|---|
| `PR.DS-01` | Since 2026-12-20 BitLocker is on for `C:`; Windows still reports it off on `D:`, which holds the Elasticsearch data | Turn on BitLocker on `D:` and keep the recovery keys off the PC |
| `PR.AA-01` | Done 2026-12-20: Windows minimum password length is `12` | None for this action |
| `RS.CO-02` | Done 2026-12-20: real e-mail channel enabled, test e-mail received | None for this action |
