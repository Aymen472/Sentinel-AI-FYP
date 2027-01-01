# Rule 2.9: a learned model of each account's own habits (2027-01-01)

**What is new.** Rules 2.3 to 2.8 use limits written by hand. Here 22 numbers say how surprising a USB day is for this account given its own earlier days
(hour, PC, plug-ins in 1, 7 and 30 days), and 80 small trees learnt on labelled CERT data weigh them together. It uses only sign-ins, sign-outs and plug-ins
(4624, 4647, 6416), no web, DNS, mail or file log and no GPU. The frozen Phase 4 model is not touched.

| Seven CERT releases | Live 2.5 | 2.5 + 2.8 | **2.5 + 2.8 + 2.9** |
|---|---|---|---|
| Insiders caught | 16/22 (52 to 87%) | 19/22 (67 to 95%) | **20/22** (72 to 97%) |
| Scenario 2, slow USB theft | 5/6 | 5/6 | 6/6 |
| Scenario 5, upload to Dropbox | 0/2 | 0/2 | 0/2 |
| False alarms per normal user-day | 0.282% | 0.299% | **0.393%** (0.374 to 0.411) |
| Worst release | 0.362% | 0.380% | 0.462% |
| Normal people flagged at least once | 10.4% | 13.0% | 17.2% |

All conditions fixed beforehand were met. **This is the second scoring** (`AMENDMENT.md`): attempt 1 (20/22, 0.402%) had used event types the live log does not have.

**Where the gain is.** The seven releases hold only six scenario 2 insiders and 2.5 already caught five, so they mainly check the false alarms. The gain shows on the
design data, where every account was judged by trees that had not seen it: r5.2 scenario 2 27/30 against 4/30 for the live rules (`design.json`).

| Design data (not evidence) | Live 2.5 | 2.5 + 2.8 | 2.5 + 2.8 + 2.9 |
|---|---|---|---|
| r4.2 | 67/70, 0.308% | 67/70, 0.332% | 69/70, 0.428% |
| r5.2 | 44/99, 0.286% | 71/99, 0.304% | 94/99, 0.387% |

**Are rules better?** The best single hand-made number (30-day plug-ins against own past) at the same false alarm budget caught 10 of 30 in scenario 2 on r5.2; the
model caught 27. Trained on r4.2 alone, an earlier version caught 13 of 30 on r5.2 at the 0.1% budget, so the gain depends partly on having seen both releases.
The rules stay because they catch scenarios 1, 3 and 4, where the model alone is weak.

**Limits**
- Scenario 2 is partly luck: 13 to 20% of normal USB users have a model alert inside a comparable window, 34 to 51% with all rules together.
- Synthetic data; the model may have learnt how the simulator writes scenario 2. No real insider and no real USB user has been scored.
- It needs 30 days of records and a USB plug-in. It says nothing about theft without USB.
- The live input code was compared with the study on 37 accounts of r4.2 (`live_input_check.py`): same alert days for 33. The other 4 differ because several Windows
  events within two minutes count as one plug-in live.
- No unused CERT release with insiders is left. An honest next test needs real logs: months of this PC and group members' PCs (false alarms), and the LANL
  authentication data with red team events (rule 2.8), whose owner asks for an e-mail address before download.
