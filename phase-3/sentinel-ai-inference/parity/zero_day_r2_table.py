"""Zero-day round 2 final table (pre-registered in ZERO_DAY_ROUNDS.md).

Candidates: v11j (live), v11u (R1), v11m (R2), each alone and OR beacon v2, each with the model's own threshold
("fixed") and with per-site calibration ("site"):
  site = for each capture, the threshold is the score that the model's own false-alarm budget (v11j java5: 5%;
  v11u/v11m op1: 1%; beacon v2 op1: 1%) of the capture's benign flows in its first 25% of time exceed.
  It is tested on the remaining 75% (benign false alarms; all attack flows for recall).
  For the owner's captures the calibration part is the first 25% of the held-out TEST half (never the training half).
Columns: owner FPR (lab + home held-out, test part), lab steps A1-A5, CTU-13 Botnet flow recall, infected hosts
caught (of 5), CTU-13 Normal FPR, normal hosts with any alert (of 9 host x scenario pairs).
"fixed" numbers use the same 75% test part, so both variants are measured on the same flows.
Output: zero_day_r2_table.json / .md.  Usage (Phase 2 venv): python zero_day_r2_table.py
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

V11 = HERE / "_v11_cache"
B2C = HERE / "_beacon2_cache"
BUDGET = {"v11j": 0.05, "v11u": 0.01, "v11m": 0.01, "beacon2": 0.01}
COLS = ["Src IP", "Dst IP", "Timestamp"]
CAL_FRAC = 0.25


def wilson(k, n):
    if not n:
        return [None, None]
    lo, hi = G.wilson(int(k), int(n))
    return [round(100 * lo, 3), round(100 * hi, 3)]


def rate(k, n):
    return {"k": int(k), "n": int(n), "pct": round(100 * k / n, 3) if n else None, "wilson95": wilson(k, n)}


def scores(name, n):
    s = {}
    for m in ("v11j", "v11u", "v11m"):
        p = V11 / f"{name}__{m}.npz"
        if p.exists():
            z = np.load(p)
            assert len(z["score"]) == n
            s[m] = (np.nan_to_num(z["score"], nan=-1.0), float(z["threshold"]), ">=")
    p = B2C / f"{name}.npz"
    if p.exists():
        z = np.load(p)
        s["beacon2"] = (np.nan_to_num(z["score"], nan=-1.0), float(z["op1"]), ">")
    return s


def alert(sc, thr, op):
    return sc >= thr if op == ">=" else sc > thr


def site_thr(sc, cal_mask, budget, op):
    b = sc[cal_mask]
    if not len(b):
        return np.inf
    q = float(np.quantile(b, 1 - budget, method="higher"))
    return q if op == ">" else np.nextafter(q, np.inf)  # ">=" models: strictly above the quantile


def split_parts(df, sites, ben_pool):
    """cal / test masks per site: calibration = ben_pool flows in the first 25% of the site's time span."""
    cal = np.zeros(len(df), bool)
    test = np.zeros(len(df), bool)
    t = df["_t"]
    for s in np.unique(sites):
        m = sites == s
        tm = t[m & ben_pool]
        if tm.empty:
            continue
        cut = tm.min() + (tm.max() - tm.min()) * CAL_FRAC
        cal |= m & ben_pool & (t <= cut).to_numpy()
        test |= m & (t > cut).to_numpy()
    return cal, test


def evaluate():
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R2", "calibration_fraction": CAL_FRAC, "budgets": BUDGET}
    data = {}
    for name in ("lab21", "home23", "ctu13"):
        df = Z.load(name, usecols=lambda c: c.strip() in COLS)
        sites = df["_file"].to_numpy() if "_file" in df.columns else np.full(len(df), name, dtype=object)
        if name == "ctu13":
            pool = df["benign"].to_numpy()
        else:
            pool = df["benign"].to_numpy() & df["half"].eq("test").to_numpy()
        cal, test = split_parts(df, sites, pool)
        data[name] = (df, sites, cal, test, scores(name, len(df)))
    models = ["v11j", "v11u", "v11m"]
    variants = {}
    for m in models + ["beacon2"]:
        variants[m] = [m]
    for m in models:
        variants[f"{m}+beacon2"] = [m, "beacon2"]
    out = {}
    for vname, parts in variants.items():
        for mode in ("fixed", "site"):
            row = {}
            owner_k = owner_n = 0
            for name, (df, sites, cal, test, S) in data.items():
                if any(p not in S for p in parts):
                    row[name] = "missing"
                    continue
                al = np.zeros(len(df), bool)
                for p in parts:
                    sc, thr, op = S[p]
                    if mode == "fixed":
                        al |= alert(sc, thr, op)
                    else:
                        for s in np.unique(sites):
                            m_ = sites == s
                            t_ = site_thr(sc, cal & m_, BUDGET[p], op)
                            al[m_] |= alert(sc[m_], t_, op)
                ben = df["benign"].to_numpy() & test
                if name in ("lab21", "home23"):
                    ben &= df["half"].eq("test").to_numpy()
                    owner_k += int((al & ben).sum()); owner_n += int(ben.sum())
                    r = {"benign_fpr_test_part": rate((al & ben).sum(), ben.sum())}
                    if name == "lab21":
                        a, v, ws = Z.lab21_windows()
                        pair, t = df["attack"].to_numpy(), df["_t"]
                        caught = set()
                        for w in ws:
                            if w["attack"]:
                                inw = ((t >= pd.Timestamp(w["start_utc"])) & (t <= pd.Timestamp(w["end_utc"]))).to_numpy()
                                if (inw & pair & al).any():
                                    caught.add(w["name"].split()[0])
                        r["lab_steps_caught"] = sorted(caught)
                    row[name] = r
                else:
                    att = df["attack"].to_numpy()
                    src, dst = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
                    inf_hosts = [(k, h) for k, v in Z.CTU13.items() for h in v["infected"]]
                    caught = [f"{k}:{h}" for k, h in inf_hosts
                              if (al & att & (sites == k) & ((src == h) | (dst == h))).any()]
                    nalert = [f"{k}:{h}" for k in Z.CTU13 for h in Z.CTU13_NORMAL
                              if (al & ben & (sites == k) & ((src == h) | (dst == h))).any()]
                    attk = att & (test if mode == "site" else np.ones(len(df), bool))
                    r = {"botnet_flow_recall": rate((al & att).sum(), att.sum()),
                         "botnet_flow_recall_test_part": rate((al & attk).sum(), attk.sum()),
                         "infected_hosts_caught": f"{len(caught)}/{len(inf_hosts)}",
                         "normal_fpr_test_part": rate((al & ben).sum(), ben.sum()),
                         "normal_hosts_alerted": f"{len(nalert)}/{len(Z.CTU13) * len(Z.CTU13_NORMAL)}",
                         "per_scenario": {k: {"recall": rate((al & att & (sites == k)).sum(), (att & (sites == k)).sum()),
                                              "fpr": rate((al & ben & (sites == k)).sum(), (ben & (sites == k)).sum())}
                                          for k in Z.CTU13}}
                    row[name] = r
            row["owner_pooled_fpr"] = rate(owner_k, owner_n)
            out[f"{vname} [{mode}]"] = row
    res["results"] = out
    return res


def main():
    res = evaluate()
    (HERE / "zero_day_r2_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    f = lambda d: "-" if not isinstance(d, dict) else f"{d['pct']}%"  # noqa: E731
    lines = ["| Candidate | Owner FPR | Lab steps | CTU-13 Botnet flows | Infected hosts | CTU-13 Normal FPR | Normal hosts alerted | Finish line |",
             "|" + "---|" * 8]
    for k, r in res["results"].items():
        c = r.get("ctu13", {}) if isinstance(r.get("ctu13"), dict) else {}
        lab = r.get("lab21", {}) if isinstance(r.get("lab21"), dict) else {}
        rec, fpr, own = c.get("botnet_flow_recall"), c.get("normal_fpr_test_part"), r.get("owner_pooled_fpr")
        ok = bool(rec and fpr and own and rec["pct"] is not None and fpr["pct"] is not None and own["pct"] is not None
                  and rec["pct"] > 95 and fpr["pct"] < 5 and own["pct"] < 5 and len(lab.get("lab_steps_caught", [])) == 5)
        lines.append(f"| {k} | {f(own)} | {', '.join(lab.get('lab_steps_caught', [])) or '-'} | {f(rec)} | "
                     f"{c.get('infected_hosts_caught', '-')} | {f(fpr)} | {c.get('normal_hosts_alerted', '-')} | "
                     f"{'MET' if ok else 'no'} |")
    (HERE / "zero_day_r2_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
