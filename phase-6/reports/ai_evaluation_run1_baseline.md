# Sentinel-AI - Local LLM evaluation (automatic grounding checks)

Generated 2026-12-14T11:09:50.222149+00:00 · model `qwen2.5:1.5b` (Ollama, CPU-only) · fresh cache (real latency).

## Alert explainer

| Metric | Value |
|---|---|
| Alerts evaluated | 47 (answered 47, errors 0) |
| Answers with an unsupported IP / event ID / number (hallucination flag) | 12.8% |
| - unsupported IP or event ID | 0.0% |
| - unsupported number | 12.8% |
| Test/replay/research alerts where the AI said it is test data | 30.3% of 33 |
| Certification / over-claim wording | 0.0% |
| Complete answers (all 3 fields) | 100.0% |
| Latency mean / median / p95 / max (s) | 33.9 / 33.0 / 52.1 / 53.4 |

By source: COMPLIANCE: 0/5 flagged; NETWORK AI: 5/19 flagged; INSIDER UEBA: 1/20 flagged; CNI HOST: 0/3 flagged

## Chatbot

Routing accuracy: **94.1%** of 17 fixed questions (the expected read-only tool was chosen). AI answers with unsupported details: 47.1% of 17.

| Question | Expected | Got | AI flags |
|---|---|---|---|
| How many failed logins in the last 24 hours? | failed_logons | failed_logons | 24 |
| pichle 7 din mein failed login kitne hue? | failed_logons | failed_logons | - |
| Was there any brute force attack this week? | failed_logons | failed_logons | - |
| How many successful logons in the last 6 hours? | logons | logons | - |
| How many network attacks in the last 7 days? | network | network | - |
| Show DDoS traffic in the last 30 days | network | network | 30 |
| Any insider threat alerts in the last 30 days? | insider | insider | 30 |
| What are the top Windows events in the last hour? | host_events | host_events | - |
| How many PowerShell process events today? | host_events | host_events | - |
| What is our compliance status? | compliance | compliance | - |
| What is the NIST CSF readiness percentage? | compliance | compliance | - |
| What is our security posture score? | posture | posture | - |
| Why is PR.AA-03 only partially compliant? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| backup ki RTO policy kya hai? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| Who is responsible for incident response? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| Give me a summary of what happened in the last 24 hours | summary | summary | 24, 72 |
| What is the weather in Lahore? | None | compliance_knowledge | no source cited by the AI |

## Limits of this evaluation

- The checks are automatic: they catch invented identifiers and numbers and a missing test-data caveat. A wrong but plausible sentence (for example a wrong attack scenario) is NOT detected; the sample below is for manual review.
- 'Unsupported number' can include harmless numbers (e.g. 'two steps'); flagged rows should be read before counting them as errors.
- One small local model (qwen2.5:1.5b) on a CPU-only laptop; results do not transfer to larger models.

## Flagged answers (for manual review)

- `3bdf5e88ba84` NETWORK AI (REPLAY_TEST): ids -, numbers ['80'], test caveat False, over-claim -  
  > This alert indicates an attempted PortScan on port 80, which could potentially expose sensitive information if exploited.
- `d729117099fb` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempt by an attacker using brute force methods to guess passwords for FTP services, which is a common method of gaining unauthorized access.
- `a8e513dc1e85` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempted DoS attack using slowloris, which is a method of slowing down a server by sending small packets that take longer to process. The risk level is extremely high at 99.19%, suggesting this could severely impact the system if it were successful.
- `1ae1de911f8e` NETWORK AI (REPLAY_TEST): ids -, numbers ['80'], test caveat False, over-claim -  
  > This alert indicates an attempted Denial of Service attack using Slowhttptest on port 80, which is a common method for slowing down a server and preventing legitimate traffic from reaching its intended destination.
- `9043a5179c88` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempted Denial of Service attack using the Hulk method, which could potentially overwhelm network resources and disrupt services.
- `daf73b2ac967` NETWORK AI (REPLAY_TEST): ids -, numbers ['445'], test caveat False, over-claim -  
  > This alert indicates an attempted Denial of Service attack using GoldenEye method on port 445, which could lead to a significant disruption in network services.
- `ccdb28fe1c6b` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in employee activity on INSIDER UEBA, with high risk detected by isolation_forest_anomaly and a slight increase in db_queries_above_user_baseline compared to previous baseline values.
- `bcdf82e147de` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates that Employee_0001 has shown unusual activity in their database queries, suggesting potential unauthorized access or data exfiltration attempts.
- `80a525dad9bd` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in employee activity that requires immediate attention. The isolation_forest_anomaly detector flagged a high risk due to unusual behavior, while db_queries_above_user_baseline suggests queries exceeding normal usage patterns by the analyst. This could indicate unautho
- `6740af2dd1d3` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates that there's an unusual pattern of activity involving EMP_0012, which could be a potential insider threat. The isolation_forest_anomaly detector flagged this as high risk with a score of 100%, suggesting it stands out significantly from normal behavior. Additionally, the db_quer
- `es-z6QUdKIBoyY3_8DPhojV` NETWORK AI (REPLAY_TEST): ids -, numbers ['100'], test caveat False, over-claim -  
  > This alert indicates that an attempted DoS attack was detected on port 80 from IP address 172.16.0.1 towards 192.168.10.50, with a high severity level of 100%. The risk is rated at 100%, suggesting it could cause significant harm.
- `es-0aQUdKIBoyY3_8DPnIjR` NETWORK AI (REPLAY_TEST): ids -, numbers ['100'], test caveat False, over-claim -  
  > A high-severity alert indicates that an attempt at a Denial of Service (DoS) attack was detected on network traffic from IP address 172.16.0.1 to 192.168.10.50:80. This is considered a critical threat as the risk level is set at 100%, indicating it could potentially cause significant disruption.
