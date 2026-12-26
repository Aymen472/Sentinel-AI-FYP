"""After the one scoring of r5.2: why scenario 2 is caught less often than on r4.2. Description only, no limit is changed. -> after.json"""
import json
import statistics
from collections import Counter

import study as S

out = {}
for release in ("r4.2", "r5.2"):
    rel = S.Release(S.DATA / ("cert_" + release.replace(".", "")) / "events.npz")
    ins, _ = S.load_answers(release)
    g = {}
    add = lambda k, v: g.setdefault(k, []).append(v)  # noqa: E731
    for n, v in ins.items():
        if v["scenario"] != 2:
            continue
        s = rel.rows[n]
        c = Counter(rel.day[s][rel.kind[s] == S.E.CONNECT].tolist())
        act = rel.active[n]
        before = sum(x for d, x in c.items() if v["first"] - 56 <= d < v["first"]) / 8
        f = v["usb"][0] if v["usb"] else None
        add("window_days", v["last"] - v["first"])
        add("own_connects_a_week_before", before)
        add("days_with_malicious_usb", len(v["usb"]))
        if f is not None:
            add("first_malicious_day_to_first_malicious_usb", f - v["first"])
            most = max(sum(x for d, x in c.items() if e - 6 <= d <= e) for e in range(f, v["last"] + 1))
            add("most_connects_in_7_days_during_theft", most)
            if before:
                add("most_connects_against_own_week", round(most / before, 2))
        add("earlier_active_days", int((act < v["first"]).sum()))
    k = rel.kind
    u = {n for n, s in rel.rows.items() if (k[s] == S.E.CONNECT).any()}
    out[release] = {"scenario_2": {a: {"min": min(b), "median": statistics.median(b), "max": max(b), "n": len(b)} for a, b in g.items()},
                    "users_with_usb": len(u), "copies_to_usb": int(((k == S.E.COPY) | (k == S.E.COPY_EXE)).sum()), "other_file_rows": int((k == S.E.FILE_OTHER).sum()),
                    "connects": int((k == S.E.CONNECT).sum())}
(S.HERE / "after.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
