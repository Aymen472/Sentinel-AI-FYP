# Official standards used by the compliance RAG

## NIST CSF 2.0 (NIST CSWP 29)

- File: `NIST.CSWP.29.pdf`, downloaded 2026-12-14 from https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf (official NIST host, HTTPS). Size 1,518,858 bytes, PDF 1.6.
- SHA-256: `3c31f46fee98cac0c4323453e5109291a213b4de7fef8c058af9bf67f717433c`
- Status: final publication, 26 February 2024. DOI https://doi.org/10.6028/NIST.CSWP.29. A US Government work, not subject to copyright in the US.
- `nist_csf_2_0_core.json`: Appendix A (CSF Core) extracted with `pdftotext -layout`, wording unchanged: 6 Functions, 22 Categories, 106 Subcategories (the official CSF 2.0 count is 106).

## ISO/IEC 27001:2022

The standard's text is copyrighted by ISO/IEC and sold, so it is not included. Only the Annex A control numbers and short titles that Phase 5 already uses appear in the corpus.

## Phase 5 control titles vs the official NIST CSF 2.0 wording

On 2026-12-14 the Phase 5 NIST controls were aligned with the official CSF 2.0 Subcategory text below. Before that, several project titles did not match the outcome NIST attaches to the ID. Changes:

| Before | After | Why |
|---|---|---|
| ID.RA-01 "Risk assessment conducted" | **ID.RA-05** "Risk assessed from threats, vulnerabilities, likelihood and impact" | Official ID.RA-01 is about vulnerabilities; risk assessment from likelihood x impact is ID.RA-05. |
| ID.RA-03 "Vulnerability scanning performed" | **ID.RA-01** "Vulnerabilities identified, validated and recorded" | Official ID.RA-03 is threat identification. |
| RS.AN-03 "Alerting system configured" | **DE.AE-06** "Adverse-event information provided to analysts and tools (alerting)" | Official RS.AN-03 is incident root-cause analysis. |
| RC.RP-01 "Backup system in place" | **PR.DS-11** "Backups created, protected, maintained and tested" | Official RC.RP-01 is executing the recovery plan. |
| RS.CO-02 "Response team designated" (Compliant) | RS.CO-02 "Internal and external stakeholders notified of incidents" (**Partially compliant**) | Same ID, official meaning. The notifier only runs in dry-run mode, so no real stakeholder notification is evidenced. |
| RC.RP-03 "Recovery time objective defined" (Compliant) | RC.RP-03 "Backup integrity verified before restoration" (**Partially compliant**) | Same ID, official meaning. Model artefacts are SHA-256 checked, but no checksum is run on ES backups before a restore. RTO/RPO targets stay in policy 04 as internal targets. |
| PR.DS-01 "Data encryption at rest and in transit" | PR.DS-01 "Data at rest protected (TLS in transit checked as PR.DS-02 evidence)" | Official PR.DS-01 is data at rest only. Status unchanged. |
| DE.CM-01 "Logging enabled" | DE.CM-01 "Networks and network services monitored" | The automated check now needs live (non-test) network flows scored by Phase 3; host logs are supporting evidence. |

Effect on the score (same live audit inputs otherwise): readiness 81.6% -> 79.8% (NIST 81.2% -> 78.8%, ISO unchanged 82.4%); Compliant 17 -> 15, Partially compliant 12 -> 14. (State on 2026-12-14; later changes are in `PHASE_5_TECHNICAL_REPORT.md`.)

The table below is generated from `config/controls_catalog.json` and `nist_csf_2_0_core.json`. Project titles are short paraphrases; the official text is what the control is assessed against.

| ID | Phase 5 title | Official NIST CSF 2.0 text |
|---|---|---|
| GV.PO-01 | Security policy documented | Policy for managing cybersecurity risks is established based on organizational context, cybersecurity strategy, and priorities and is communicated and enforced |
| GV.RR-02 | Roles and responsibilities defined | Roles, responsibilities, and authorities related to cybersecurity risk management are established, communicated, understood, and enforced |
| GV.RM-01 | Risk management strategy exists | Risk management objectives are established and agreed to by organizational stakeholders |
| ID.AM-01 | Asset inventory maintained | Inventories of hardware managed by the organization are maintained |
| ID.RA-05 | Risk assessed from threats, vulnerabilities, likelihood and impact | Threats, vulnerabilities, likelihoods, and impacts are used to understand inherent risk and inform risk response prioritization |
| ID.RA-01 | Vulnerabilities identified, validated and recorded | Vulnerabilities in assets are identified, validated, and recorded |
| PR.AA-03 | MFA enabled | Users, services, and hardware are authenticated |
| PR.DS-01 | Data at rest protected (TLS in transit checked as PR.DS-02 evidence) | The confidentiality, integrity, and availability of data-at-rest are protected |
| PR.AA-05 | Access control implemented | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| PR.AA-01 | Password policy enforced | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| DE.CM-01 | Networks and network services monitored | Networks and network services are monitored to find potentially adverse events |
| DE.CM-09 | Continuous monitoring active | Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events |
| DE.AE-02 | Anomaly detection system deployed | Potentially adverse events are analyzed to better understand associated activities |
| RS.MA-01 | Incident response plan exists | The incident response plan is executed in coordination with relevant third parties once an incident is declared |
| DE.AE-06 | Adverse-event information provided to analysts and tools (alerting) | Information on adverse events is provided to authorized staff and tools |
| RS.CO-02 | Internal and external stakeholders notified of incidents | Internal and external stakeholders are notified of incidents |
| PR.DS-11 | Backups created, protected, maintained and tested | Backups of data are created, protected, maintained, and tested |
| RC.RP-05 | Disaster recovery plan tested | The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed |
| RC.RP-03 | Backup integrity verified before restoration | The integrity of backups and other restoration assets is verified before using them for restoration |
