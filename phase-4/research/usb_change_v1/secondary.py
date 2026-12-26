"""Secondary result, asked for after the protocol was frozen: what do the live file-count USB rules 2.2/2.3 add to 2.4 + new?

  secondary.py r4.2|r5.2     repeats study.evaluate with the frozen limits (no choice is made) -> secondary.json (counts only)
"""
import json
import sys

import study as S

release = sys.argv[1]
DIR = S.DATA / ("cert_" + release.replace(".", ""))
folder = DIR / "extracted" / "r4.2" if release == "r4.2" else DIR / "extracted"
calls, plain = [], S.score


def keep(rel, ins, bad, hits, full=False):
    r = plain(rel, ins, bad, hits, full)
    calls.append(({(n, d) for n, ds in hits.items() for d in set(ds) if n not in ins and (n, d) not in bad}, r[1], ins))
    return r


S.score = keep
res = S.evaluate(release, DIR / "events.npz", folder)
stored = json.loads((S.HERE / ("design_r42.json" if release == "r4.2" else "fresh_r52.json")).read_text(encoding="utf-8"))
assert res["rules"] == stored["rules"], "not the same numbers as the main run"
got = dict(zip(res["rules"], calls))
(vol, f_vol, ins), (behave, f_new, _) = got["2.2 and 2.3 file counts"], got["2.4 + new"]
only = [n for n in ins if f_vol[n] is not None and f_new[n] is None]
out = {"insiders_caught_only_by_file_counts": {str(s): sum(ins[n]["scenario"] == s for n in only) for s in sorted({v["scenario"] for v in ins.values()})},
       "false_alarm_user_days": {"file counts": len(vol), "2.4 + new": len(behave), "both": len(vol & behave), "all": len(vol | behave)},
       "share_of_all_false_alarms_only_from_file_counts": round(len(vol - behave) / len(vol | behave), 4)}
p = S.HERE / "secondary.json"
old = json.loads(p.read_text()) if p.exists() else {}
p.write_text(json.dumps({**old, release: out}, indent=1))
print(json.dumps(out))
