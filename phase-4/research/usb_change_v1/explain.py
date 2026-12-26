"""CERT r4.2 (design data): why rules 2.4 miss scenario 3 and are late on scenario 2. Counts only -> explain.json"""
import csv, json, statistics as st, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "slow_theft_v1"), str(HERE)]
import usb_new_behaviour as old
import events as E

D = HERE.parents[1] / "data" / "cert_r42"
z = np.load(D / "events.npz")
U, P, T, K, names = z["user"], z["pc"], z["t"], z["kind"], z["users"]
day = T // 86400
date = lambda d: str((E.T0 + timedelta(days=int(d))).date())
rows = {str(n): slice(*np.searchsorted(U, [i, i + 1])) for i, n in enumerate(names)}
ans = {}
for s in (1, 2, 3):
    for f in (D / "answers" / "answers" / f"r4.2-{s}").glob("*.csv"):
        dv = []
        allv = []
        who = f.stem.split("-")[-1]
        for r in csv.reader(open(f, encoding="utf-8", errors="replace")):
            if r[3] != who:
                continue
            d = (datetime.strptime(r[2][:10], "%m/%d/%Y") - E.T0).days
            allv.append(d)
            if r[0] == "device" and r[5].strip() == "Connect":
                dv.append(d)
        ans[who] = (s, min(allv), max(allv), sorted(dv))
out = {}
med = lambda v: {"min": min(v), "median": st.median(v), "max": max(v), "n": len(v)} if v else None

lt = []
g = defaultdict(list)
for who, (s, a, b, dv) in ans.items():
    if s != 2:
        continue
    sl = rows[who]; m = K[sl] == E.CONNECT; c = Counter(day[sl][m].tolist())
    g["first malicious day to first malicious USB connect"].append(dv[0] - a)
    g["malicious USB connects"].append(len(dv)); g["days with malicious USB"].append(len(set(dv)))
    g["first USB to last malicious day"].append(b - dv[0])
    wk = lambda x: sum(n for d, n in c.items() if x <= d < x + 7)
    g["own connects a week, 8 weeks before"].append(round(sum(wk(dv[0] - 7 * i) for i in range(1, 9)) / 8, 1))
    for i in range(4):
        g[f"connects in week {i + 1} after first malicious USB"].append(wk(dv[0] + 7 * i))
out["scenario_2"] = {k: med(v) for k, v in g.items()}

# usual PC, visits, prior use
main_user = {}
lg = K == E.LOGON
def visitor_features(who, d0):
    pass
g = defaultdict(list)
for who, (s, a, b, dv) in ans.items():
    if s != 3:
        continue
    sl = rows[who]; t, p, k = T[sl], P[sl], K[sl]
    first = dv[0]
    own = Counter(p[(k == E.LOGON) & (t // 86400 < first)].tolist()).most_common(1)[0][0]
    on = [(int(x), int(y)) for x, y in zip(t[(k == E.CONNECT) & (t // 86400 == first)], p[(k == E.CONNECT) & (t // 86400 == first)])]
    tgt = [y for _, y in on if y != own]
    prev = (t // 86400 < first)
    g["earlier USB days"].append(len(set(t[(k == E.CONNECT) & prev] // 86400)))
    g["earlier logon days"].append(len(set(t[(k == E.LOGON) & prev] // 86400)))
    g["other PCs with a logon in the past"].append(len(set(p[(k == E.LOGON) & prev])) - 1)
    g["earlier logon days on the target PC"].append(len(set(t[(k == E.LOGON) & prev & (p == tgt[0])] // 86400)) if tgt else -1)
    g["USB hour on the target PC"].append([x % 86400 // 3600 for x, y in on if y != own][0] if tgt else -1)
    g["earlier exe copies"].append(int(((k == E.COPY_EXE) & prev).sum()))
out["scenario_3"] = {k: med(v) for k, v in g.items()}

# how common is it among normal users: connects on a PC that is not the user's most used PC
ins = set(ans); n = other = 0; users = set(); exe_users = 0; many = 0
for who, sl in rows.items():
    if who in ins:
        continue
    t, p, k = T[sl], P[sl], K[sl]
    exe_users += bool((k == E.COPY_EXE).any())
    own = Counter(p[k == E.LOGON].tolist()).most_common(1)[0][0]
    m = k == E.CONNECT
    n += int(m.sum()); o = int((m & (p != own)).sum()); other += o
    if o: users.add(who)
    many += len(set(p[k == E.LOGON])) > 5
out["normal_users"] = {"users": 1000 - len(ins), "connects": n, "connects_not_on_most_used_pc": other, "users_with_such_a_connect": len(users),
                       "users_with_logons_on_more_than_5_pcs": many, "users_with_exe_copies": exe_users}
(HERE / "explain.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
