# Sentinel-AI - Local LLM evaluation (automatic grounding checks)

Generated 2026-12-14T11:42:13.339774+00:00 · model `qwen2.5:1.5b` (Ollama, CPU-only) · fresh cache (real latency).

## Alert explainer

| Metric | Value |
|---|---|
| Alerts evaluated | 50 (answered 50, errors 0) |
| Answers with an unsupported IP / event ID / number (hallucination flag) | 0.0% |
| - unsupported IP or event ID | 0.0% |
| - unsupported number | 0.0% |
| Test/replay/research alerts where the AI said it is test data | 16.7% of 36 |
| Certification / over-claim wording | 0.0% |
| Complete answers (all 3 fields) | 100.0% |
| Latency mean / median / p95 / max (s) | 31.5 / 31.7 / 39.9 / 46.4 |

By source: COMPLIANCE: 0/5 flagged; NETWORK AI: 0/19 flagged; INSIDER UEBA: 0/25 flagged; CNI HOST: 0/1 flagged

## Chatbot

Routing accuracy: **100.0%** of 17 fixed questions (the expected read-only tool was chosen). AI answers with unsupported details: 18.8% of 16.

| Question | Expected | Got | AI flags |
|---|---|---|---|
| How many failed logins in the last 24 hours? | failed_logons | failed_logons | - |
| pichle 7 din mein failed login kitne hue? | failed_logons | failed_logons | - |
| Was there any brute force attack this week? | failed_logons | failed_logons | - |
| How many successful logons in the last 6 hours? | logons | logons | - |
| How many network attacks in the last 7 days? | network | network | - |
| Show DDoS traffic in the last 30 days | network | network | - |
| Any insider threat alerts in the last 30 days? | insider | insider | - |
| What are the top Windows events in the last hour? | host_events | host_events | - |
| How many PowerShell process events today? | host_events | host_events | - |
| What is our compliance status? | compliance | compliance | - |
| What is the NIST CSF readiness percentage? | compliance | compliance | - |
| What is our security posture score? | posture | posture | - |
| Why is PR.AA-03 only partially compliant? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| backup ki RTO policy kya hai? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| Who is responsible for incident response? | compliance_knowledge | compliance_knowledge | no source cited by the AI |
| Give me a summary of what happened in the last 24 hours | summary | summary | - |
| What is the weather in Lahore? | None | None | - |

## Run 1 (baseline) vs this run

Changes after run 1: explainer prompt v2 (no ports/IPs/numbers outside the facts; explicit test-data instruction), chatbot no longer routes unknown questions to the compliance search, numbers typed by the user (e.g. '24 hours') are not counted as unsupported, sentence-final numbers are now detected. The alert sets differ slightly (run 1: 47, this run: 50; more insider research-dataset alerts).

| Metric | Run 1 | This run |
|---|---|---|
| Alerts evaluated | 47 | 50 |
| Hallucination flag (unsupported IP/event ID/number) % | 12.8 | 0.0 |
| Model itself states the test-data caveat % | 30.3 | 16.7 |
| Median latency (s) | 33.0 | 31.7 |
| Chatbot routing accuracy % | 94.1 | 100.0 |
| Chatbot answers with unsupported details % | 47.1 | 18.8 |

The model states the test-data caveat in only a minority of answers even when told to, so the dashboard adds the caveat in code (a red 'Test data' line on every replay/test/research alert). That guarantee comes from the code, not from the model.

## Limits of this evaluation

- The checks are automatic: they catch invented identifiers and numbers and a missing test-data caveat. A wrong but plausible sentence (for example a wrong attack scenario) is NOT detected; the sample below is for manual review.
- 'Unsupported number' can include harmless numbers (e.g. 'two steps'); flagged rows should be read before counting them as errors.
- One small local model (qwen2.5:1.5b) on a CPU-only laptop; results do not transfer to larger models.

## Flagged answers (for manual review)

- `3bdf5e88ba84` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempt at port scanning on the network, which could potentially reveal internal services and open ports for further attacks.
- `a8e513dc1e85` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempt at a Denial of Service attack using Slowloris, which is designed to exhaust resources and slow down network performance.
- `1ae1de911f8e` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempt at a Denial of Service attack using Slowhttptest, which is designed to make a server slow and unresponsive by sending requests that take longer than normal.
- `9043a5179c88` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempted Denial of Service attack using the Hulk method on the endpoint 'p3-e2e-3d5c65fd5d-013'. The severity is high, suggesting a significant risk level.
- `daf73b2ac967` NETWORK AI (REPLAY_TEST): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an attempted Denial of Service attack on a network endpoint using GoldenEye, which is a type of service exhaustion flood tactic.
- `ccdb28fe1c6b` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in user behavior that could potentially indicate unauthorized access or privilege escalation attempts.
- `bcdf82e147de` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in employee activity on INSIDER UEBA platform. The isolation_forest_anomaly detector flagged a high risk due to unusual behavior, specifically a significant deviation from normal database query patterns. Additionally, there is a discrepancy between the user's baseline
- `80a525dad9bd` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in the analyst's database queries activity, which has been flagged as high risk by the isolation_forest_anomaly detector and exceeded the user baseline for recent queries.
- `8b30430cb0fc` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in the Insider UEBA model's risk assessment for EMP_0061, a developer account. The isolation_forest_anomaly detector flagged this as high-risk with a score of 100%, while db_queries_above_user_baseline shows a significant increase compared to normal activity levels.
- `8211e2774446` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in employee activity on INSIDER UEBA platform for EMP_0008, with a high risk score of 100/100. The isolation_forest_anomaly detector flagged a spike in failed login attempts from the user's account.
- `ebefbab6249b` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates that there's an unusual pattern of behavior for EMP_0032, which could be a potential insider threat. The isolation_forest_anomaly detector suggests this is due to anomalies in data patterns (score: 95.6/100), while the db_queries_above_user_baseline shows higher-than-normal data
- `d17166b3b720` INSIDER UEBA (UEBA_BATCH): ids -, numbers -, test caveat False, over-claim -  
  > This alert indicates an anomaly in employee activity that could potentially lead to unauthorized access and privilege escalation.
