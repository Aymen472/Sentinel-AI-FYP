# Sentinel-AI Compliance Assessment Report (NIST CSF 2.0 & ISO/IEC 27001:2022)

**Generated (UTC):** `2026-12-20T12:03:45.420447+00:00`  
**Posture Band:** **STRONG POSTURE (Prototype Assessment)**  
> **Disclaimer:** Automated academic security assessment prototype. Not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification. Organizational, people, and physical controls require human auditor verification.

## Executive Metrics

| Metric | Value |
|---|---|
| Assessed Compliance Score (verified controls only) | **89.5%** |
| Conservative Readiness Score (unassessed = 0%) | **89.5%** |
| Evidence Coverage | **100.0%** (29/29 applicable) |
| Status Breakdown | Compliant: 22, Partially compliant: 7, Non-compliant: 0, Insufficient evidence: 0, Not applicable: 1 |
| Manual (self-attested) rows with verified, hashed evidence | **17/17** |
| Manual claims capped by automated probes | **0** |

> Manual rows are self-attested by the FYP team and backed by hashed policy files in phase-5/docs/policies; they are not an independent third-party audit.

## Control-by-Control Results

| ID | Framework | Function | Control | Status | Source | Evidence |
|---|---|---|---|---|---|---|
| `GV.PO-01` | NIST CSF 2.0 | GOVERN | Security policy documented | **Compliant** | `manual-auditor` | Prototype CNI information security policy documented and approved for FYP lab. |
| `GV.RR-02` | NIST CSF 2.0 | GOVERN | Roles and responsibilities defined | **Compliant** | `manual-auditor` | RACI matrix for SOC admin ML engineer CNI operator and auditor defined. |
| `GV.RM-01` | NIST CSF 2.0 | GOVERN | Risk management strategy exists | **Compliant** | `manual-auditor` | Detection thresholds SLA targets and risk appetite bands documented. |
| `ID.AM-01` | NIST CSF 2.0 | IDENTIFY | Asset inventory maintained | **Compliant** | `automated-config` | Asset register (0 days old, refreshed weekly): 1 host, 7 containers, 260 installed programs, 11 data stores, 10 model files. Scope: the single lab host; other network devices are not listed. |
| `ID.RA-05` | NIST CSF 2.0 | IDENTIFY | Risk assessed from threats, vulnerabilities, likelihood and impact | **Compliant** | `manual-auditor` | Residual risks documented (Phase 7 defense matrix); Phase 6 assessment report scores every risk with a 5x5 likelihood x impact matrix and uses it to prioritise remediation. |
| `ID.RA-01` | NIST CSF 2.0 | IDENTIFY | Vulnerabilities identified, validated and recorded | **Partially compliant** | `manual-auditor` | Trivy scan of all 7 running container images and 12 dependency files on 2026-12-19. After updating both project-built images the critical findings fell from 69 to 24 (none in the project-built images) and high findings from 1120 to 666. The 24 critical findings were triaged (draft, owner review pending). Still open: high findings not validated one by one, Windows and its installed programs not scanned, scan not scheduled. |
| `PR.AA-03` | NIST CSF 2.0 | PROTECT | MFA enabled | **Partially compliant** | `manual-auditor` | Web access to the SOC dashboard and Kibana requires password + TOTP (Authelia behind Caddy on 443; 5601/8080 bound to 127.0.0.1); automated test PASS. Not covered: ES API 9200, Windows logon, Phase 5 API 8002, local loopback access. |
| `PR.DS-01` | NIST CSF 2.0 | PROTECT | Data at rest protected (TLS in transit checked as PR.DS-02 evidence) | **Partially compliant** | `automated-live` | Encryption in transit (live HTTPS verified via http.p12 + elasticsearch-ca.pem) verified; host BitLocker protection read from Windows: C: on, D: off. Every drive with Sentinel data must be on; D: holds the Elasticsearch data. |
| `PR.AA-05` | NIST CSF 2.0 | PROTECT | Access control implemented | **Compliant** | `automated-live` | xpack.security.enabled=true verified in elasticsearch.yml; live unauthenticated GET / rejected with HTTP 401; .gitignore protects .env and .p12 secrets. Audit probe authenticates as `sentinel_compliance` (roles: sentinel_compliance; least-privilege service account, not superuser). |
| `PR.AA-01` | NIST CSF 2.0 | PROTECT | Password policy enforced | **Compliant** | `manual-auditor` | Auth 401 enforced and .env protected; Windows local policy minimum password length set to 12 (net accounts, verified 2026-12-20; policy-module/data/windows_policy.json). |
| `DE.CM-01` | NIST CSF 2.0 | DETECT | Networks and network services monitored | **Compliant** | `automated-live` | 1835 live network flows (non-test datasets) captured and scored by the Phase 3 model in sentinel-ml-alerts; supporting host logs: 28 auth + 684926 Windows docs. Known limit: live CICFlowMeter features differ from the training contract (documented in Phase 3). |
| `DE.CM-09` | NIST CSF 2.0 | DETECT | Continuous monitoring active | **Compliant** | `automated-live` | All 3 Compose healthchecks configured; live ES cluster=green and Kibana /api/status available. |
| `DE.AE-02` | NIST CSF 2.0 | DETECT | Anomaly detection system deployed | **Compliant** | `automated-live` | Phase 3 network API and Phase 4 UEBA bundle verified; ES holds 4997 network alerts and 79 insider docs. |
| `RS.MA-01` | NIST CSF 2.0 | RESPOND | Incident response plan exists | **Compliant** | `manual-auditor` | 4-step CNI SOC incident triage containment and recovery playbook documented. |
| `DE.AE-06` | NIST CSF 2.0 | DETECT | Adverse-event information provided to analysts and tools (alerting) | **Compliant** | `automated-live` | Live alerting active in Kibana/ES: 26 insider alerts (sentinel.alert=true) and 4997 ML network alert docs. |
| `RS.CO-02` | NIST CSF 2.0 | RESPOND | Internal and external stakeholders notified of incidents | **Compliant** | `manual-auditor` | IR roster with escalation contacts documented; Phase 6 notifier switched from dry-run to real SMTP (Gmail App Password, STARTTLS with certificate verification, settings only in gitignored phase-6/.env.smtp). Live test e-mail delivered 2026-12-20 08:43 UTC (phase-6/reports/notifications_audit.jsonl, kind=test, result=sent); High/Critical alerts, daily digest and back-online notices now go by e-mail. |
| `PR.DS-11` | NIST CSF 2.0 | PROTECT | Backups created, protected, maintained and tested | **Compliant** | `automated-config` | Created: daily scheduled snapshot of 161 Elasticsearch indices plus 7 frozen model files. Protected: second copy on OneDrive, every file SHA-256 verified. Maintained: evidence must be at most 3 days old. Tested: weekly full restore drill passed. Limit: the OneDrive copy has no extra encryption of its own. |
| `RC.RP-05` | NIST CSF 2.0 | RECOVER | Disaster recovery plan tested | **Compliant** | `automated-config` | Weekly scheduled restore drill: all 161 sentinel-* indices (737858 documents) restored under new names in 682.9 s, document counts matched. Limit: same cluster, not a rebuild on a second machine. |
| `RC.RP-03` | NIST CSF 2.0 | RECOVER | Backup integrity verified before restoration | **Compliant** | `automated-config` | Before each scheduled restore drill the backup is checked: 4303 repository files match their SHA-256 manifest and Elasticsearch's _verify_integrity reports 0 anomalies; a failed check stops the restore. |
| `A.5.1` | ISO/IEC 27001:2022 | Organizational Controls | Information security policy exists | **Compliant** | `manual-auditor` | ISMS-aligned prototype cybersecurity policy published in phase-5/docs/policies. |
| `A.5.9` | ISO/IEC 27001:2022 | Organizational Controls | Asset management process defined | **Compliant** | `manual-auditor` | Asset ownership inventory lifecycle and SHA-256 verification process defined. |
| `A.5.19` | ISO/IEC 27001:2022 | Organizational Controls | Supplier relationship security managed | **Partially compliant** | `manual-auditor` | Pinned Elastic 9.5.2 and Python lockfiles verified; formal vendor SLA register pending. |
| `A.6.3` | ISO/IEC 27001:2022 | People Controls | Security awareness training conducted | **Partially compliant** | `manual-auditor` | Team handover security training guides & secret hygiene SOPs complete; LMS pending. |
| `A.6.1` | ISO/IEC 27001:2022 | People Controls | Background verification checks performed | **Not applicable** | `manual-auditor` | HR employee background screening not applicable to academic FYP research lab. |
| `A.7.2` | ISO/IEC 27001:2022 | Physical Controls | Physical entry controls implemented | **Partially compliant** | `manual-auditor` | Host OS lock active on DESKTOP-839O98J; enterprise badge/CCTV logs pending prod. |
| `A.7.13` | ISO/IEC 27001:2022 | Physical Controls | Equipment maintenance secured | **Partially compliant** | `manual-auditor` | Host Windows 11 patches active; formal ITAD hardware sanitization log pending prod. |
| `A.8.5` | ISO/IEC 27001:2022 | Technological Controls | Access rights and secure authentication managed | **Compliant** | `automated-live` | xpack.security.enabled=true verified in elasticsearch.yml; live unauthenticated GET / rejected with HTTP 401; .gitignore protects .env and .p12 secrets. Audit probe authenticates as `sentinel_compliance` (roles: sentinel_compliance; least-privilege service account, not superuser). |
| `A.8.7` | ISO/IEC 27001:2022 | Technological Controls | Malware protection deployed | **Compliant** | `manual-auditor` | Windows Defender verified active on DESKTOP-839O98J (Antivirus & RealTime=True). |
| `A.8.13` | ISO/IEC 27001:2022 | Technological Controls | Data backup and artifact integrity performed | **Compliant** | `automated-config` | Daily scheduled Elasticsearch snapshot sentinel-20261220t080003z (161 indices) copied to OneDrive with every file SHA-256 verified; Phase 2/4 model hashes are checked on every Phase 7 run. Limit: the copy has no extra encryption of its own. |
| `A.8.20` | ISO/IEC 27001:2022 | Technological Controls | Network security and TLS controls in place | **Compliant** | `automated-live` | Encrypted hops: Elasticsearch HTTPS (http.p12), Logstash -> Elasticsearch output TLS, Winlogbeat -> Logstash Beats input (5044) TLS, Kibana server HTTPS (5601). Plaintext / unverified hops: none. |