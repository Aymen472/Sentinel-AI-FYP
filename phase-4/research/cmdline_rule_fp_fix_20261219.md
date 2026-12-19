# Credential-dump rule: text searches are no longer alerts (2026-12-19)

## Problem
The rule in `phase-4/src/windows_cmdline_signals.py` raised "Credential dumping command" when the words `procdump` and `lsass` stood near each other anywhere in a command line. Searching for these words, or writing a note about them, was enough for a HIGH alert. This also caused the 07:34 UTC alert of 2026-12-19 (see `live_insider_overwrite_20261219.md`).

## Change (rule logic only)
- `procdump` must be called on lsass: directly, or with a dump option and lsass in the same command.
- The arguments of a text-search tool (grep, findstr, rg, Select-String) are not judged. They end at the next command, so a dump after a search in the same line still alerts.
- A tool only named like a search tool but called with the dump options of procdump is still judged.
- Frozen model, thresholds and all other rules are unchanged.

## Measurement
Old and new rule on the same stored events: 293,411 unique process, service, task and account events from the 30 days up to 2026-12-19 17:50 UTC.

| Rule | Before | After |
|---|---|---|
| Credential dump | 40 | 1 |
| Suspicious PowerShell (4688) | 3 | 3 |
| Discovery commands (all kinds) | 24 | 24 |
| Elevation to admin | 7 | 7 |

All 40 earlier hits were text in commands of the developer's AI assistant (Claude Code); none was a real dump. They come from only **three** commands, because Git Bash starts many child processes with the same command line:

| Time (UTC) | Hits | What it was | After |
|---|---|---|---|
| 07:29 | 9 | search of the rule files | 0 |
| 07:30 | 1 | writing a Kibana rule file | 1 |
| 17:45-17:46 | 30 | writing a note about this rule | 0 |

## Nothing real was lost
- The two planned sessions of 2026-12-16, scored end to end with the new code: all 4 behaviours caught in both (first session IT STOCK 86.38 and sentinel_test 81.33; re-test 100.0 and 100.0).
- Nine public OTRF attack recordings: identical hits for every rule, including the two with a credential-dump command (SAM copy with esentutl, LSASS dump with comsvcs.dll).
- `--mode batch --dry-run`: 30 scored, 14 alerts.
- Tests: 16 dump commands that must alert and 9 search or text examples that must not (`phase-4/tests/test_live_rules.py`).

## Limits
- **One false hit remains:** text with `comsvcs.dll` and `minidump` that is written to a file, not searched. Loosening that pattern could hide a real dump, so it was left.
- The same command also triggers the PowerShell rule because it contains the word "mimikatz". That rule was not changed here, so the 07:00 hour still scored 85.07. It was fixed afterwards, see `powershell_rule_fp_fix_20261219.md`.
- The sample is small: three commands on one PC, and no real credential dump was ever run on it. The evidence that real dumps are still caught is two public recordings and hand-written examples.
- The labels were set by the AI assistant that wrote the fix, after seeing the hits. This is not a blind test.
- A dump tool that is renamed, and whose command line names neither lsass, a SAM/NTDS file nor comsvcs.dll, is not seen by this rule, before or after. Command-line rules can be evaded.
