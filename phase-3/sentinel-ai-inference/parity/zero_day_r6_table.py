"""Zero-day round 6: a supervised host-window model (new idea class; see ZERO_DAY_ROUNDS.md, R6).

R2-R5 used flow models trained on CICIDS2017 (+ CSE-2018 benign) plus host rules. R5 showed that families unlike
the training botnets (adware, miners) are almost not seen. R6 instead learns host *behaviour* per 15-minute window
(host_window.py) from many families and networks: every capture that is now SEEN (R2b, R3, R4, R5 malware and
CTU-Normal, CSE-2018 bot victims, CICIDS2017 Monday benign hosts, the owner's TRAIN halves).

  python zero_day_r6_table.py prep SET   -> caches window features, labels and per-flow E2 alerts for one set
  python zero_day_r6_table.py design     -> leave-one-capture-out on SEEN data; chooses the window budget;
                                            writes zero_day_r6_design.json. Never reads an R6 test capture.
Flow alert (variant "E2+HW") = E2 (live combo rule, per-site calibration as in R3-R5) OR the flow's local host has a
window score at or above the HW threshold in the flow's 15-minute bin. A live system would raise the HW part at the
end of the bin, so HW alerts arrive up to 15 minutes late.
"""
from __future__ import annotations

import gc
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import host_window as H  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import CAL_FRAC, rate  # noqa: E402

CACHE = HERE / "_r6_cache"
FLOW_COLS = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Total Fwd Packet",
             "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet", "Label"]
CTU_SETS = ("ctu_r2b", "ctu_r3", "ctu_r4", "ctu_r5")
EXCLUDE = {"mal_323_trickster"}  # README host sends only multicast (R4 post-hoc note): not a valid label
BUDGETS = [0.002, 0.005, 0.01, 0.02]
SEED = 20261228


def _spec(name):
    return {"ctu_r2b": Z.R2B, "ctu_r3": Z.R3, "ctu_r4": Z.R4, "ctu_r5": Z.R5}[name]


def _secs(t: pd.Series) -> np.ndarray:
    return (t.astype("int64") / 1e9).where(t.notna(), np.nan).to_numpy(dtype="float64")


def _windows(df: pd.DataFrame, secs: np.ndarray):
    rows = H.endpoint_rows(df["Src IP"], df["Dst IP"], df["Dst Port"], df["Protocol"], secs,
                           df["Total Length of Fwd Packet"], df["Total Length of Bwd Packet"], df["Total Fwd Packet"],
                           df["Total Bwd packets"], df["Flow Duration"])
    return rows, H.window_features(rows)


def _attack_windows(rows: pd.DataFrame, att: np.ndarray) -> set:
    r = rows[att[rows["flow"].to_numpy()]]
    return set(zip(r["host"], r["bin"]))


def _e2(name, half=None):
    """Per-flow E2 alerts and the masks R3-R5 use, from the R5 machinery (scores come from the existing caches)."""
    import zero_day_r5_table as R5
    R5.evidence = lambda d, name: {}  # R6 does not use the R5 channel evidence
    d = R5.setup(name, half or "test")
    al, hosts = R5.run(d, "E2")
    keep = {k: d[k] for k in ("sites", "test", "att", "src", "dst", "secs", "bad_hosts", "bots", "normals", "name")}
    keep["benign"] = d["df"]["benign"].to_numpy()
    keep["e2"], keep["e2_hosts"] = al, hosts
    if name == "lab21":
        import zero_day_r3_table as R3
        keep["lab_attack"] = d["df"]["attack"].to_numpy()
        keep["t"] = d["df"]["_t"]
        keep["lab_steps_e2"] = R3.lab_steps(d, al)
    del d
    gc.collect()
    return keep


def prep(name):
    CACHE.mkdir(exist_ok=True)
    out = {"name": name}
    if name in CTU_SETS:
        spec = _spec(name)
        parts = []
        for key, (host, kind) in spec.items():
            df = pd.read_csv(getattr(Z, {"ctu_r2b": "R2B_FLOWS", "ctu_r3": "R3_FLOWS", "ctu_r4": "R4_FLOWS",
                                         "ctu_r5": "R5_FLOWS"}[name]) / f"{key}.pcap_Flow.csv",
                             low_memory=False, usecols=lambda c: c.strip() in FLOW_COLS)
            df.columns = df.columns.str.strip()
            rows, f = _windows(df, _secs(Z.start_time(df["Timestamp"])))
            hs = set(host.split(","))
            lab = np.where([h in hs for h in f.index.get_level_values(0)], 1 if kind == "attack" else 0, -1)
            parts.append(f.assign(label=lab, group=f"{name}:{key}", set=name, half=""))
            del df, rows
        out["windows"] = pd.concat(parts)
        out["flows"] = {"main": _e2(name)}
    elif name in ("lab21", "home23"):
        df = Z.load(name, usecols=lambda c: c.strip() in FLOW_COLS)
        secs = _secs(df["_t"])
        rows, f = _windows(df, secs)
        bad = _attack_windows(rows, df["attack"].to_numpy())
        ben = df["benign"].to_numpy() & df["_t"].notna().to_numpy()
        cut = float(np.median(secs[ben]))  # same split as zero_day_sets._halves (median start of benign flows)
        b_end = (f.index.get_level_values(1).to_numpy() + 1) * H.BIN_S
        b_start = f.index.get_level_values(1).to_numpy() * H.BIN_S
        half = np.where(b_end <= cut, "train", np.where(b_start > cut, "test", "split"))
        lab = np.array([-1 if (h, b) in bad else 0 for h, b in f.index])
        out["windows"] = f.assign(label=lab, group=name, set=name, half=half)
        out["rows"] = rows[["flow", "host", "bin"]]
        out["flows"] = {"test": _e2(name, "test"), "train": _e2(name, "train")}
        del df
    elif name == "cicids_monday":
        df = Z.load(name, usecols=lambda c: c.strip() in FLOW_COLS)
        rows, f = _windows(df, _secs(df["_t"]))
        out["windows"] = f.assign(label=0, group=name, set=name, half="")
        del df, rows
    elif name == "cse18":
        df = Z.load(name, usecols=lambda c: c.strip() in FLOW_COLS)
        rows, f = _windows(df, _secs(df["_t"]))
        bad = _attack_windows(rows, df["attack"].to_numpy())
        hosts = f.index.get_level_values(0)
        lab = np.array([1 if (h, b) in bad else (-1 if h in Z.CSE18_VICTIMS else 0) for h, b in f.index])
        out["windows"] = f.assign(label=lab, group=name, set=name, half="")
        del df, rows, hosts
    else:
        raise KeyError(name)
    if name in CTU_SETS:
        # flow -> window rows for the flow-level metrics (rebuilt from the same files, all captures of the set)
        rr = []
        off = 0
        for key in _spec(name):
            df = pd.read_csv(getattr(Z, {"ctu_r2b": "R2B_FLOWS", "ctu_r3": "R3_FLOWS", "ctu_r4": "R4_FLOWS",
                                         "ctu_r5": "R5_FLOWS"}[name]) / f"{key}.pcap_Flow.csv",
                             low_memory=False, usecols=lambda c: c.strip() in FLOW_COLS)
            df.columns = df.columns.str.strip()
            rows, _ = _windows(df, _secs(Z.start_time(df["Timestamp"])))
            rr.append(rows[["flow", "host", "bin"]].assign(flow=rows["flow"] + off, key=key))
            off += len(df)
            del df
        out["rows"] = pd.concat(rr, ignore_index=True)
        assert off == len(out["flows"]["main"]["att"]), "flow order differs from zero_day_sets.load"
    with open(CACHE / f"{name}.pkl", "wb") as fh:
        pickle.dump(out, fh, protocol=pickle.HIGHEST_PROTOCOL)
    w = out["windows"]
    print(name, "windows", len(w), "labels", w["label"].value_counts().to_dict(), flush=True)


def load_cache(name):
    with open(CACHE / f"{name}.pkl", "rb") as fh:
        return pickle.load(fh)


def train(W: pd.DataFrame):
    from xgboost import XGBClassifier
    W = W[W["label"] >= 0]
    y = W["label"].to_numpy()
    # every capture/network counts the same, and both classes carry the same total weight
    gw = 1.0 / W.groupby("group")["label"].transform("size").to_numpy()
    w = gw.copy()
    for c in (0, 1):
        m = y == c
        w[m] *= 0.5 / w[m].sum()
    m = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8,
                      min_child_weight=1e-4, tree_method="hist", n_jobs=4, random_state=SEED, verbosity=0)
    m.fit(W[H.FEATURES].to_numpy(dtype=float), y, sample_weight=w * len(y))
    return m


def window_thr(m, W: pd.DataFrame, budget: float) -> float:
    """Threshold so that at most `budget` of benign FLOWS (window size n) in the training data fall in alerted
    windows; each benign group (network) weighted equally."""
    B = W[W["label"] == 0]
    s = m.predict_proba(B[H.FEATURES].to_numpy(dtype=float))[:, 1]
    wt = B["n"].to_numpy(dtype=float) / B.groupby("group")["n"].transform("sum").to_numpy()
    o = np.argsort(-s)
    cum = np.cumsum(wt[o]) / wt.sum()
    ok = np.flatnonzero(cum <= budget)
    return float(np.nextafter(s[o][ok[-1]], np.inf)) if len(ok) else float(np.nextafter(s.max(), np.inf))


def hw_flow_alert(m, thr, windows: pd.DataFrame, rows: pd.DataFrame, n_flows: int) -> np.ndarray:
    sc = pd.Series(m.predict_proba(windows[H.FEATURES].to_numpy(dtype=float))[:, 1], index=windows.index)
    s = H.flow_windows(rows, n_flows, sc)
    return np.nan_to_num(s, nan=-1.0) >= thr


def _flow_metrics(fl, al):
    test = fl["test"]
    clean = test & np.array([x not in fl["bad_hosts"] for x in fl["src"]])
    r = {"benign_flow_fpr": rate((al & test).sum(), test.sum()), "clean_host_flow_fpr": rate((al & clean).sum(), clean.sum())}
    if fl["att"].any():
        r["malware_flow_recall"] = rate((al & fl["att"]).sum(), fl["att"].sum())
    return r


def design():
    sets = {n: load_cache(n) for n in CTU_SETS + ("lab21", "home23", "cicids_monday", "cse18")}
    W = pd.concat([s["windows"] for s in sets.values()])
    W = W[~W["group"].isin([f"ctu_r4:{k}" for k in EXCLUDE])]
    W = W[~((W["set"].isin(["lab21", "home23"])) & (W["half"] != "train"))]  # owner: TRAIN half only
    res = {"design_data": sorted(W["group"].unique().tolist()), "excluded": sorted(EXCLUDE), "budgets": BUDGETS,
           "windows": {str(k): int(v) for k, v in W["label"].value_counts().items()}, "folds": {}}
    held = sorted(g for g in W["group"].unique() if g.startswith("ctu_")) + ["lab21", "home23"]
    pooled = {b: {"att_k": 0, "att_n": 0, "e2_k": 0, "ben_k": 0, "ben_n": 0, "e2b_k": 0} for b in BUDGETS}
    per_cap = {}
    for g in held:
        tr = W[W["group"] != g]
        m = train(tr)
        name, key = (g.split(":") + [None])[:2]
        s = sets[name]
        fl = s["flows"]["main"] if name in CTU_SETS else s["flows"]["train"]
        rows = s["rows"]
        if key is not None:
            rows = rows[rows["key"] == key]
            fmask = fl["sites"] == key
        else:
            fmask = np.ones(len(fl["att"]), bool)
        wins = s["windows"][s["windows"]["group"] == g] if key is not None else s["windows"]
        per_cap[g] = {}
        for b in BUDGETS:
            thr = window_thr(m, tr, b)
            hw = hw_flow_alert(m, thr, wins, rows, len(fl["att"])) & fmask
            al = fl["e2"] | hw
            att = fl["att"] & fmask
            ben = fl["test"] & fmask
            p = pooled[b]
            p["att_k"] += int((al & att).sum()); p["att_n"] += int(att.sum()); p["e2_k"] += int((fl["e2"] & att).sum())
            p["ben_k"] += int((al & ben).sum()); p["ben_n"] += int(ben.sum()); p["e2b_k"] += int((fl["e2"] & ben).sum())
            per_cap[g][str(b)] = {"thr": thr, "malware": rate((al & att).sum(), att.sum()) if att.any() else None,
                                  "e2_malware": rate((fl["e2"] & att).sum(), att.sum()) if att.any() else None,
                                  "fpr": rate((al & ben).sum(), ben.sum()) if ben.any() else None,
                                  "e2_fpr": rate((fl["e2"] & ben).sum(), ben.sum()) if ben.any() else None}
        print(g, {b: (v["malware"] or v["fpr"])["pct"] for b, v in per_cap[g].items()}, flush=True)
        del m
        gc.collect()
    res["folds"] = per_cap
    res["pooled"] = {str(b): {"malware_E2+HW": rate(p["att_k"], p["att_n"]), "malware_E2": rate(p["e2_k"], p["att_n"]),
                              "fpr_E2+HW": rate(p["ben_k"], p["ben_n"]), "fpr_E2": rate(p["e2b_k"], p["ben_n"])}
                     for b, p in pooled.items()}
    # choice rule (fixed before the run): every held-out benign site (CTU normal capture, owner lab/home train half)
    # under 5% flow FPR with E2+HW, then the budget with the highest pooled malware recall
    ok = []
    for b in BUDGETS:
        f = [v[str(b)]["fpr"]["pct"] for g, v in per_cap.items() if v[str(b)]["fpr"] is not None]
        if all(x < 5 for x in f):
            ok.append(b)
    res["chosen_budget"] = max(ok, key=lambda b: res["pooled"][str(b)]["malware_E2+HW"]["pct"]) if ok else None
    c = res["chosen_budget"]
    res["design_gain_over_E2"] = bool(c is not None and res["pooled"][str(c)]["malware_E2+HW"]["pct"]
                                      > res["pooled"][str(c)]["malware_E2"]["pct"] + 1.0)
    for b in BUDGETS:
        print(b, res["pooled"][str(b)])
    print("chosen", c, "gain", res["design_gain_over_E2"])
    (HERE / "zero_day_r6_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    {"prep": lambda: prep(sys.argv[2]), "design": design}[sys.argv[1]]()
