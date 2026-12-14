# Official standards used by the compliance RAG

## NIST CSF 2.0 (NIST CSWP 29)

- File: `NIST.CSWP.29.pdf`, downloaded 2026-12-14 from https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf (official NIST host, HTTPS). Size 1,518,858 bytes, PDF 1.6.
- SHA-256: `3c31f46fee98cac0c4323453e5109291a213b4de7fef8c058af9bf67f717433c`
- Status: final publication, 26 February 2024. DOI https://doi.org/10.6028/NIST.CSWP.29. A US Government work, not subject to copyright in the US.
- `nist_csf_2_0_core.json`: Appendix A (CSF Core) extracted with `pdftotext -layout`, wording unchanged: 6 Functions, 22 Categories, 106 Subcategories (the official CSF 2.0 count is 106).

## ISO/IEC 27001:2022

The standard's text is copyrighted by ISO/IEC and sold, so it is not included. Only the Annex A control numbers and short titles that Phase 5 already uses appear in the corpus.

## Phase 5 control titles vs the official NIST CSF 2.0 wording

Phase 5 uses short project titles for each NIST control ID. The table puts them next to the official Subcategory text. The last column is a reviewer judgement (not automatic) of how closely the project title matches the official outcome. Rows marked *differs* should be re-mapped or re-titled before a viva; this RAG shows the official text next to the audit result so the difference is visible.

| ID | Phase 5 title | Official NIST CSF 2.0 text | Match |
|---|---|---|---|
| GV.PO-01 | Security policy documented | Policy for managing cybersecurity risks is established based on organizational context, cybersecurity strategy, and priorities and is communicated and enforced | close |
| GV.RR-02 | Roles and responsibilities defined | Roles, responsibilities, and authorities related to cybersecurity risk management are established, communicated, understood, and enforced | close |
| GV.RM-01 | Risk management strategy exists | Risk management objectives are established and agreed to by organizational stakeholders | close |
| ID.AM-01 | Asset inventory maintained | Inventories of hardware managed by the organization are maintained | close |
| ID.RA-01 | Risk assessment conducted | Vulnerabilities in assets are identified, validated, and recorded | close |
| ID.RA-03 | Vulnerability scanning performed | Internal and external threats to the organization are identified and recorded | differs |
| PR.AA-03 | MFA enabled | Users, services, and hardware are authenticated | close |
| PR.DS-01 | Data encryption at rest and in transit | The confidentiality, integrity, and availability of data-at-rest are protected | partly |
| PR.AA-05 | Access control implemented | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties | close |
| PR.AA-01 | Password policy enforced | Identities and credentials for authorized users, services, and hardware are managed by the organization | close |
| DE.CM-01 | Logging enabled | Networks and network services are monitored to find potentially adverse events | partly |
| DE.CM-09 | Continuous monitoring active | Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events | close |
| DE.AE-02 | Anomaly detection system deployed | Potentially adverse events are analyzed to better understand associated activities | close |
| RS.MA-01 | Incident response plan exists | The incident response plan is executed in coordination with relevant third parties once an incident is declared | close |
| RS.AN-03 | Alerting system configured | Analysis is performed to establish what has taken place during an incident and the root cause of the incident | differs |
| RS.CO-02 | Response team designated | Internal and external stakeholders are notified of incidents | differs |
| RC.RP-01 | Backup system in place | The recovery portion of the incident response plan is executed once initiated from the incident response process | differs |
| RC.RP-05 | Disaster recovery plan tested | The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed | close |
| RC.RP-03 | Recovery time objective defined | The integrity of backups and other restoration assets is verified before using them for restoration | differs |
