"""How often does each candidate "high" cut-off fire on measured v11j scores? (attack flows vs normal flows)

Reads saved per-flow scores only (_v11_cache, _cal_cache; no model is loaded or changed). Sets:
  lab21 / home23   the owner's own captures (normal traffic) and the 21 Dec lab attack steps
  cicids_friday    CICIDS2017 Friday; the live bundle was trained on all days, so attack scores there are optimistic
  cicids_monday    normal day used to set the java1/java2/java5 cut-offs (half of it), so its rates are by design
  cse18            independent CSE-CIC-IDS2018 Botnet captures (never tuned on)
Output: severity_v11j_eval.json
Usage (Phase 2 venv): python severity_v11j_eval.py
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

CUTS = {"alert (java5)": 0.33075264363207346, "0.60": 0.60, "0.70": 0.70, "0.75": 0.75, "java2": 0.8109470122920229,
        "java1": 0.8654991706072105, "old 0.90": 0.90}
COLS = ["Src IP", "Dst IP", "Timestamp", "Label"]


def row(s, mask):
    s = np.nan_to_num(s[mask], nan=-1.0)
    n = len(s)
    return {"flows": int(n), "max": round(float(s.max()), 4) if n else None,
            "at_or_above": {k: {"k": int((s >= c).sum()), "pct": round(100 * float((s >= c).mean()), 3) if n else None}
                            for k, c in CUTS.items()}}


def main():
    out = {"cuts": CUTS, "sets": {}}
    for name in ("lab21", "home23", "cicids_friday", "cse18"):
        df = Z.load(name, usecols=lambda c: c.strip() in COLS)
        s = np.load(HERE / "_v11_cache" / f"{name}__v11j.npz")["score"]
        assert len(s) == len(df), name
        r = {}
        if name == "cicids_friday":
            lab = df["Label"].astype(str).str.strip()
            r["normal"] = row(s, (lab == "BENIGN").to_numpy())
            for f in ("DDoS", "Portscan", "Botnet"):
                r[f] = row(s, (lab == f).to_numpy())
        elif name == "cse18":
            c2 = df["attack"].to_numpy()
            r["non-C2 (normal)"], r["Botnet C2"] = row(s, ~c2), row(s, c2)
        else:
            r["normal"] = row(s, df["benign"].to_numpy())
        if name == "lab21":
            _, _, ws = Z.lab21_windows()
            pair, t = df["attack"].to_numpy(), df["_t"]
            for w in ws:
                if w["attack"]:
                    inw = ((t >= pd.Timestamp(w["start_utc"])) & (t <= pd.Timestamp(w["end_utc"]))).to_numpy()
                    r[w["name"]] = row(s, inw & pair)
        out["sets"][name] = r
    z = np.load(HERE / "_cal_cache" / "monday.npz", allow_pickle=True)
    out["sets"]["cicids_monday"] = {"normal": row(z["bundle_all"], np.ones(len(z["bundle_all"]), bool))}
    (HERE / "severity_v11j_eval.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    for n, r in out["sets"].items():
        for g, d in r.items():
            print(f"{n:14s}{g[:34]:36s}n={d['flows']:7d} max={d['max']}", " ".join(f"{k}:{v['k']}({v['pct']}%)" for k, v in d["at_or_above"].items()))


if __name__ == "__main__":
    main()
