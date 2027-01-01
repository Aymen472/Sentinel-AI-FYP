# New dashboard page: what was kept

30 December 2026. `/` now shows the group member's layout (Umair1103/Sentinel-AI, commit b0b8500). The server, the APIs, `aggregator.py`
and the score are ours and unchanged. **The earlier page is still at `/classic`.**

Files: `src/static/dashboard.html`, `dashboard.css`, `dashboard.js`, `console.js`. `src/app.py` only serves them.

| Feature of the classic page | Where it is now | Checked in the browser |
|---|---|---|
| Posture score, four pillars, penalties, formula, sensitivity, triage integrity | Home, "How the score is worked out" | Yes: 85.8, grade A, same as before the switch |
| KPI cards, donuts, chart, module health, recommendations | Home | Yes: 4 cards, 3 donuts, chart loads, 5 modules, 4 recommendations |
| Live stream (SSE), new-alert counter, toast, sound, desktop pop-ups | Home and top bar | Yes: stream connected; counter and toast with a made-up event in the page. Sound and Windows pop-ups not tried |
| Service status, last update time | Top bar and Home | Yes |
| Alert feed with filters | Alerts, plus search, status, data and severity boxes | Yes: each filter and the search |
| Triage with analyst token, reason of 10+ characters, one change at a time | Alerts, details panel | Yes, with saving simulated: short reason refused, wrong token asked again, 3 quick clicks sent 1 change |
| Reopened insider alerts, closures without a reason marked | Alerts, details panel | Closed alert with its reason: yes. No reopened alert on screen today |
| Decision by v11m combo, v4 and v11j as second opinions | Alerts details, Network | Yes on replay rows, which v4 decides |
| SHAP signals with their values | Alerts details, live feed, cases | Yes |
| AI Explain and Investigate | Alerts details ("Explain", "Run checks") | Yes, both answered |
| MITRE ATT&CK table | Alerts, "Attack techniques" | Yes: 17 rows |
| Cases (SOAR-lite, dry-run) | Cases | Yes: 100 shown; approving with saving simulated |
| Network results, replay and live apart | Network | Yes |
| Industrial Modbus detector (simulated plant) | Industrial (CNI) | Yes |
| Citizen database demo (made-up data) | Citizen database (demo) | Yes: 6 alerts |
| Computers, index counts, Phase 2 model and its limits | Endpoints | Yes |
| Risky users, insider alerts, model benchmarks | Users | Yes |
| NIST CSF / ISO 27001 scores, status, gaps | Compliance | Yes |
| Organisation policy: upload, sample, confirm, edit, reject, check | Compliance, "Your own policy" | Sample, edit and check with saving simulated. No policy is loaded, so rule rows were not seen; upload not tried |
| PDF report with time range (also custom) and AI on/off | Reports, plus progress bar and Cancel | Yes: 1 hour report without AI downloaded in 29.9 s; custom range boxes appear. Cancel not tried |
| Executive PDF, HTML report, Kibana, audit service links | Reports and side menu | Links shown, not each opened |
| Phase 7 verification table | Verification | Yes |
| Ask Sentinel chat with AI switch | Button at the bottom right | Yes, with AI off |
| Expired-login banner | Top of every page | Not seen: needs an expired login |

Added on 2 January 2027 from their version, adapted (`src/soc_views.py`, all read-only, no effect on any score):

| New part | Where | Note |
|---|---|---|
| Settings overview | Settings | Sources, network rules, notifications. No key or token is shown. Nothing can be changed here |
| Activity log | Settings | Reviews, case changes, refused attempts. Client addresses stay in the files |
| Report history with download | Reports | Only names of the form SAI-AR-... inside the report folder are served |
| Evidence from each computer | Compliance | Ours counts the events that really arrived in the last 24 hours. Says "Not assessed" with the reason otherwise |
| How much of each standard is checked | Compliance | 10 of 93 ISO 27001 controls and 19 of 106 NIST CSF subcategories |

Still left out on purpose: Incidents, Suricata/Zeek sensors, and connected devices (without the hotspot there is only this PC to show).

"No recent logs" means that a computer has sent nothing for 15 minutes. The page works this out itself.

Also checked on 30 December 2026: all 11 views at phone width (390 px) without sideways scrolling, dark and light theme, `/classic`
still served. Changes were not saved during the check, so the live triage and case records were not touched. Screenshots:
`reports/screenshots_20261230/` (kept on this PC, not in git).
