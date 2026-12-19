# PowerShell rule: naming Mimikatz is no longer an alert (2026-12-19)

## Problem
The rule "Suspicious PowerShell execution signature" fired when the word `mimikatz` appeared anywhere in a command line that also contained the word "powershell". A search for the word, or writing a detection rule about it, raised an alert. This is the same kind of fault as in `cmdline_rule_fp_fix_20261219.md`.

## Change (rule logic only, `phase-4/src/windows_cmdline_signals.py`)
- Mimikatz now needs a sign of use: `Invoke-Mimikatz`, a module command (`sekurlsa::`, `lsadump::`, `privilege::debug` and similar), a path or URL to the tool, or the tool called as a command. The module commands are new: they also catch a renamed tool.
- For every PowerShell signature, the arguments of a text-search tool (grep, findstr, rg, Select-String) are not judged, also inside an encoded command. A command after the search is still judged.
- Unchanged: the encoded and hidden-window check, the AMSI and Defender-exclusion words, download plus execute, all thresholds, and the frozen model.

## Measurement
Old and new rule on the same 306,222 stored events from the 30 days up to 2026-12-19 18:00 UTC: 294,046 process events (4688), 11,985 Windows PowerShell channel events and 191 others. Script-block events (4103/4104) are not collected on this PC, so there were none.

| Hit (UTC) | What it was | Before | After |
|---|---|---|---|
| 16 Dec 11:50 | planned test, encoded command | alert | alert |
| 16 Dec 12:59 | planned re-test, encoded command | alert | alert |
| 19 Dec 07:30 | AI assistant's command: a search, then writing a Kibana rule file | alert | none |
| **Total** | | **3** | **2** |

Nothing new was flagged.

## Nothing real was lost
- The 16 Dec sessions, scored end to end: 4 of 4 behaviours caught in both (first session 86.38 and 81.33; re-test 100.0 and 100.0).
- Nine public OTRF attack recordings: identical counts for every rule and event type. In the Empire Mimikatz recording, all 4,644 matching PowerShell events still match.
- `--mode batch --dry-run`: 30 scored, 14 alerts.
- Tests: 20 attack commands that must alert and 9 texts that must not (`phase-4/tests/test_live_rules.py`).

## The 19 Dec 07:00 UTC hour
A dry-run re-score now gives **60.0 medium** instead of 85.07 high. It is still a false alert: the credential-dump rule matches the Kibana rule text in the same command. The stored record was not changed.

## Limits
- **Very small sample.** The change removes one false hit, on one PC. No false-positive rate can be claimed from this.
- The labels were set by the AI assistant that wrote the fix, after seeing the hits. This is not a blind test.
- Text can still match if it contains a complete attack command, for example a note with a full `Invoke-Mimikatz -DumpCreds` line, or the AMSI words outside a search.
- Mimikatz started without PowerShell in its command line is not seen by this rule, before or after. Hidden or split strings can also evade it.
- A new way of calling the tool that fits none of the listed forms would now be missed, where the bare word would have matched.
