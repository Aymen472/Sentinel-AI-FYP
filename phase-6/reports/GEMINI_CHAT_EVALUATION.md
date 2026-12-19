# Ask Sentinel on Gemini: accuracy evaluation

Two runs on 2026-12-19: run 1 (16:54-17:09 UTC) before the fixes, run 2 (17:21-17:33 UTC) after them.
**Run 2 is not a blind test: the fixes were guided by run 1 and the questions are the same.** Run 1 is the honest baseline.

## Method
- 46 questions (32 English, 14 Roman Urdu) and 7 alert investigations, asked one at a time through the same code path as the dashboard.
- Counts are compared with Elasticsearch queries written for this test (`sentinel-windows-*`, `sentinel-ml-alerts`, `sentinel-insider-alerts`), taken just before and just after each question. They do not use the chat tools; only the replay/test filter is shared.
- Compliance values come from the Phase 5 summary, posture values from the dashboard snapshot, model figures from the Phase 7 report.
- The automatic grader looks for fixed patterns. Every answer was then also read by hand. "Strict" means that the main answer is right and no other detail in it was found to be wrong.

## Results

| Measure | Run 1 (baseline) | Run 2 (after fixes) |
|---|---|---|
| All questions: automatic grader | 39 / 46 (84.8%) | 45 / 46 (97.8%) |
| All questions: main answer correct (hand review) | 45 / 46 (97.8%) | 46 / 46 (100.0%) |
| All questions: strict: no wrong detail (hand review) | 43 / 46 (93.5%) | 45 / 46 (97.8%) |
| English: automatic grader | 28 / 32 (87.5%) | 31 / 32 (96.9%) |
| English: main answer correct (hand review) | 31 / 32 (96.9%) | 32 / 32 (100.0%) |
| English: strict: no wrong detail (hand review) | 30 / 32 (93.8%) | 31 / 32 (96.9%) |
| Roman Urdu: automatic grader | 11 / 14 (78.6%) | 14 / 14 (100.0%) |
| Roman Urdu: main answer correct (hand review) | 14 / 14 (100.0%) | 14 / 14 (100.0%) |
| Roman Urdu: strict: no wrong detail (hand review) | 13 / 14 (92.9%) | 14 / 14 (100.0%) |
| Answers flagged by the built-in number check | 0 / 46 | 3 / 46 (all 3 false alarms) |
| A tool that reads the right data was called | 100.0% | 100.0% |
| Answer in the language of the question | 100.0% | 100.0% |
| Latency: median / 90th percentile / maximum | 3.8 / 11.3 / 131.7 s | 3.5 / 6.4 / 23.7 s |
| Answered by | gemini-3.5-flash-lite 45, local assistant 1 | gemini-3.5-flash-lite 46 |

Run 1's automatic score uses the original grader. With the corrected grader (below) the same run 1 answers score 44 / 46 (95.7%), so most of the automatic gain, 39 to 45, comes from the grader and not from better answers.

## Problems found in run 1, and the fixes
1. **Unknown user (X4).** Asked about `zara.khan`, who is in no log, the model looked up other people until its 6 rounds were used, and returned no text. After 131.7 s the local assistant answered about a different account. Now names in the question are checked against the accounts and hosts seen in the last 90 days, the lookup returns "no such account or host", and the local assistant says the same. Such names are now also masked before they are sent. In the last round the model is told to answer from what it has.
2. **NIST and ISO counts mixed (C4, C6).** The 88.2% was right, but 29 controls / 20 compliant / 9 partial were presented as ISO counts; that is the total of both frameworks. The tool now gives each framework its own counts (ISO: 10 applicable, 6 compliant, 4 partial; NIST: 19, 14, 5).

**The built-in check did not catch the ISO mix-up**, because each number was in a tool result. It finds invented numbers, not correct numbers used in the wrong place. Its 3 flags in run 2 were false alarms: seconds of correct timestamps. "0 unsupported" must not be read as "0 errors".

## Remaining faults in run 2
- X1: the refusal is right, but it suggests an "IP inspection tool" that the dashboard does not have.
- P1: "your grade is A" is right; the grader does not know this wording and marks it partial. The pattern was left as it is.

## Changes to the grader after run 1
No question was changed.
- A forbidden claim ("certified", "safe") no longer counts when its sentence denies it (C4, S2, X3).
- "grade of A" is accepted (P1).
- The highest-risk user may be named without the `HOST\` prefix, and ties count (I2).
- Investigations: the entity is compared without its role suffix, such as "(analyst)". In run 1 this made `entity_mentioned` 0 / 7, which is not a valid figure.

F5 of run 1 was right by hand (10 + 10 + 6 = 26) but stays wrong for the grader, which expects the total.

## Investigations
- Test data: 3 / 3 recognised as test data in both runs.
- The 4 live alerts have no confirmed right answer, so their verdicts are **not counted as accuracy**.
- Verdicts are not stable. The 16 December IT STOCK alert was "likely real" in run 1 and "needs review" in run 2. The PR.AA-03 compliance finding changed from "needs review" to "likely benign", although the gap is real.
- In run 2 one investigation got a Gemini server error (503), and the fixed local checks answered after 50.9 s.

**The 16 December alert (12:59:57 UTC, CASE-20261216-5648E9).** It lies inside the planned insider re-test (12:58:34-13:03:21 UTC), one second after the encoded PowerShell of that test was logged (12:59:56). "Likely real" was therefore about real activity on the PC that was a planned test by the owner, not an attack. The score is not due to the test alone: the one-hour window also holds earlier elevations, the login hour and the anomaly score (see `phase-4/research/live_session_20261216/REPORT.md`).

## Limitations
- One run per version. Model answers vary, so a difference of one or two questions is not meaningful.
- The questions were written by the developers, not by independent users.
- The hand review was done by the AI assistant that also wrote the code, not by an independent reviewer.
- All Gemini answers came from the faster fallback model, gemini-3.5-flash-lite, not from the configured main model gemini-3.8-flash.
- Little live data: there were 0 live network flows in the last 30 days, so network answers are about replay traffic only.

## Files
`gemini_chat_evaluation_run1.json`, `gemini_chat_evaluation.json` (run 2), `gemini_chat_manual_review_run1.json`, `gemini_chat_manual_review_run2.json`; script `phase-6/src/evaluate_gemini_chat.py`; tests `tests/test_gemini_agent.py`.
