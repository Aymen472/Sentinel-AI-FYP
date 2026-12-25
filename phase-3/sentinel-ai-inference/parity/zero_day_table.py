"""One table for the 25 Dec 2026 zero-day study: v11j (live decider), v11n, v11u, beacon detector and OR-combinations.

Reads the per-flow results written by beacon_eval.py (_beacon_cache) and score_sets_v11.py (_v11_cache); computes
nothing new about the models. A combination alerts on a flow when either part alerts.
Columns:
  owner held-out FPR   benign flows of the TEST half (later half by time) of the 21 Dec lab and 23 Dec home captures
  lab steps            21 Dec lab attack steps with at least one alert on attacker<->victim flows in the step window
  Friday CICIDS        FPR on benign flows, recall per family. Botnet here is NOT independent: this day was studied
                       many times and v11j's live bundle (all days) was trained on it.
  CSE-2018 Botnet      independent final check (never tuned on): C2 flow recall, infected hosts with >= 1 alert on a
                       C2 flow, FPR on all non-C2 flows of the 14 host captures.
Output: zero_day_table.json and zero_day_table.md
Usage (Phase 2 venv): python zero_day_table.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "phase-2" / "sentinel-ai-ml"))
import zero_day_sets as Z  # noqa: E402
import generalisation_v6 as G  # noqa: E402

BEACON = HERE / "_beacon_cache"
V11 = HERE / "_v11_cache"
BEACON_VARIANT, BEACON_OP = "infra", "op5"  # op1 does not exist: >1% of benign CICIDS host-windows score 1.0
SETS = ["lab21", "home23", "cicids_friday", "cse18"]
COLS = ["Src IP", "Dst IP", "Timestamp", "Label"]


def wilson(k, n):
    if not n:
        return [None, None]
    lo, hi = G.wilson(int(k), int(n))
    return [round(100 * lo, 3), round(100 * hi, 3)]


def rate(k, n):
    return {"k": int(k), "n": int(n), "pct": round(100 * k / n, 3) if n else None, "wilson95": wilson(k, n)}


def alerts(name, n):
    a = {}
    for m in ("v11j", "v11n", "v11u"):
        p = V11 / f"{name}__{m}.npz"
        if p.exists():
            z = np.load(p)
            s = z["score"]
            assert len(s) == n, (name, m)
            a[m] = np.nan_to_num(s, nan=-1.0) >= float(z["threshold"])
    p = BEACON / f"{name}_{BEACON_VARIANT}_{BEACON_OP}_flags.npz"
    if p.exists():
        a["beacon"] = np.load(p)["flags"]
        assert len(a["beacon"]) == n
    for m in ("v11j", "v11u"):
        if m in a and "beacon" in a:
            a[f"{m}+beacon"] = a[m] | a["beacon"]
    return a


def main():
    res = {"beacon": f"{BEACON_VARIANT} {BEACON_OP}", "sets": {}}
    owner = {}
    for name in SETS:
        try:
            df = Z.load(name, usecols=lambda c: c.strip() in COLS)
        except FileNotFoundError:
            res["sets"][name] = "not available"
            continue
        A = alerts(name, len(df))
        r = {}
        if name in ("lab21", "home23"):
            ben = df["benign"].to_numpy() & df["half"].eq("test").to_numpy()
            for m, al in A.items():
                r[m] = {"heldout_benign_fpr": rate((al & ben).sum(), ben.sum())}
                owner.setdefault(m, [0, 0])
                owner[m][0] += int((al & ben).sum()); owner[m][1] += int(ben.sum())
            if name == "lab21":
                a, v, ws = Z.lab21_windows()
                pair = df["attack"].to_numpy()
                t = df["_t"]
                for m, al in A.items():
                    steps = {}
                    for w in ws:
                        if not w["attack"]:
                            continue
                        inw = ((t >= pd.Timestamp(w["start_utc"])) & (t <= pd.Timestamp(w["end_utc"]))).to_numpy()
                        steps[w["name"]] = {"pair_flows": int((inw & pair).sum()), "alerts": int((inw & pair & al).sum())}
                    r[m]["lab_steps"] = steps
                    caught = {k.split()[0] for k, x in steps.items() if x["alerts"]}
                    r[m]["lab_steps_caught"] = sorted(caught)
        elif name == "cicids_friday":
            lab = df["Label"].astype(str).str.strip()
            ben = (lab == "BENIGN").to_numpy()
            for m, al in A.items():
                r[m] = {"benign_fpr": rate((al & ben).sum(), ben.sum()),
                        "recall": {f: rate((al & (lab == f).to_numpy()).sum(), (lab == f).sum())
                                   for f in ("DDoS", "Portscan", "Botnet")}}
        else:
            c2 = df["attack"].to_numpy()
            src, dst = df["Src IP"].astype(str), df["Dst IP"].astype(str)
            host = np.where(src.eq(Z.CSE18_C2), dst, src)
            for m, al in A.items():
                hosts = sorted(set(host[c2]))
                caught = sorted(set(host[c2 & al]))
                r[m] = {"c2_flow_recall": rate((al & c2).sum(), c2.sum()),
                        "infected_hosts_caught": f"{len(caught)}/{len(hosts)}",
                        "benign_fpr_all_non_c2": rate((al & ~c2).sum(), (~c2).sum())}
        res["sets"][name] = r
    res["owner_heldout_pooled"] = {m: rate(k, n) for m, (k, n) in owner.items()}
    (HERE / "zero_day_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    lines = ["| Model | Owner held-out FPR (lab+home) | Lab steps caught | Friday FPR | Friday DDoS | Friday Botnet (seen) |"
             " CSE-2018 Bot C2 flows | CSE-2018 hosts | CSE-2018 FPR |", "|" + "---|" * 9]
    S = res["sets"]
    for m in ["v11j", "v11n", "v11u", "beacon", "v11j+beacon", "v11u+beacon"]:
        def g(path, default="-"):
            x = S
            try:
                for p in path:
                    x = x[p]
                return x
            except (KeyError, TypeError):
                return default
        f = lambda d: "-" if d in ("-", None) or not isinstance(d, dict) else f"{d['pct']}% ({d['k']}/{d['n']})"  # noqa: E731
        lines.append(f"| {m} | {f(res['owner_heldout_pooled'].get(m, '-'))} | {', '.join(g(['lab21', m, 'lab_steps_caught'], [])) or '-'} | "
                     f"{f(g(['cicids_friday', m, 'benign_fpr']))} | {f(g(['cicids_friday', m, 'recall', 'DDoS']))} | "
                     f"{f(g(['cicids_friday', m, 'recall', 'Botnet']))} | {f(g(['cse18', m, 'c2_flow_recall']))} | "
                     f"{g(['cse18', m, 'infected_hosts_caught'])} | {f(g(['cse18', m, 'benign_fpr_all_non_c2']))} |")
    (HERE / "zero_day_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
