# Rule 2.8: sign-ins on other people's PCs (2027-01-01)

An account that signs in on 3 or more PCs of other people for the first time within 30 days raises a medium alert. Windows sign-ins only.

| Seven CERT releases, scored once after the freeze | Live 2.5 | 2.5 + 2.8 |
|---|---|---|
| Insiders caught | 16/22 (52 to 87%) | **19/22** (67 to 95%) |
| Scenario 4 (another person's PC) | 0/3 | 3/3 |
| False alarms per normal user-day | 0.282% | 0.299% (rule alone 0.017%) |
| Worst release | 0.362% | 0.380% |
| Normal people flagged at least once | 10.4% | 13.0% |

Design data (r4.2 + r5.2, not evidence): rule alone 29 of 30 in scenario 4; 138/169 with 2.5 against 111/169. By chance a normal USB user has such an alert in
0.7 to 2.4% of comparable windows, so the three catches are not luck.

**Limits.** Partly fresh: other rules were scored on these releases before (`protocol.json`). Only three scenario 4 insiders. Synthetic data. The rule is silent while
only one PC sends its log, which is the case today, and a local account name must mean one person on every PC.
