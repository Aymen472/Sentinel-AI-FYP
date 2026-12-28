"""Zero-day round R8 (ZERO_DAY_ROUNDS.md R8): a supervised FLOW model (FM) trained on the study's own SEEN malware.

  prep   : per seen set, flow features (float32), labels, sites, calibration/test masks and the live-rule (E2) alerts
           into _r8_cache/<set>.npz; CSE-2018 and CICIDS Monday benign samples (training only).
  design : leave-one-SET-out (R2b, R3, R4, R5, R6, owner), budgets {0.5, 1, 2}%, per-site thresholds; chooses B by the
           pre-registered rule, then trains the final FM once on all design data and writes its SHA-256.
  prep_test / test : the R8 unseen set, scored once (see test()).
Never reads the R8 test files in prep/design.
"""
from __future__ import annotations

import hashlib
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate, wilson  # noqa: E402

CACHE = HERE / "_r8_cache"
SEED = 20261229
CAP = 30000
BUDGETS = [0.005, 0.01, 0.02]
EXCLUDE = {"mal_323_trickster"}
CTU = ("ctu_r2b", "ctu_r3", "ctu_r4", "ctu_r5", "ctu_r6")
OWNER = ("lab21", "home23")
ID_COLS = {"Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Label"}
XGB = dict(n_estimators=400, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8,
           tree_method="hist", random_state=SEED, n_jobs=4)


def feats():
    cols = pd.read_csv(Z.R6_FLOWS / "mal_409_hancitor.pcap_Flow.csv", nrows=50)
    cols.columns = cols.columns.str.strip()
    return [c for c in cols.columns if c not in ID_COLS and pd.api.types.is_numeric_dtype(cols[c])]


def _X(name, F):
    df = Z.load(name, usecols=lambda c: c.strip() in set(F) | {"Src IP", "Dst IP", "Timestamp", "Label"})
    X = df[F].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X.to_numpy(dtype=np.float32), df


def prep(name):
    """One seen set -> _r8_cache/<name>.npz."""
    import zero_day_r5_table as R5
    R5.evidence = lambda d, n: {}
    CACHE.mkdir(exist_ok=True)
    F = feats()
    d = R5.setup(name, half="train" if name in OWNER else "test")
    e2, _ = R5.run(d, "E2")
    X, df = _X(name, F)
    assert len(X) == len(d["df"]), (len(X), len(d["df"]))
    sites = np.asarray(d["sites"]).astype(str)
    att = np.asarray(d["att"], bool)
    if name in OWNER:  # owner TRAIN half only; lab attack flows left out of everything here
        keep = df["half"].eq("train").to_numpy() & ~att
        normals = [name]
    else:
        keep = ~np.isin(sites, list(EXCLUDE))
        normals = list(d["normals"])
    np.savez_compressed(CACHE / f"{name}.npz", X=X[keep], att=att[keep], sites=sites[keep],
                        cal=np.asarray(d["cal"], bool)[keep], test=np.asarray(d["test"], bool)[keep], e2=e2[keep],
                        normals=np.array(normals), bots=np.array([b for b in d["bots"] if b not in EXCLUDE]),
                        feats=np.array(F))
    print("prep", name, int(keep.sum()), "flows", int(att[keep].sum()), "malware", flush=True)


def prep_extra():
    """Training-only benign samples: CSE-2018 hosts that never talk to the bot C2, CICIDS2017 Monday."""
    rng = np.random.default_rng(SEED)
    F = feats()
    out = {}
    X, df = _X("cse18", F)
    s, dd = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
    talk = set(s[df["attack"].to_numpy()]) | set(dd[df["attack"].to_numpy()])
    talk.discard(Z.CSE18_C2)
    ok = np.flatnonzero(~np.isin(s, list(talk)) & ~np.isin(dd, list(talk)) & df["benign"].to_numpy())
    out["cse18"] = X[rng.choice(ok, min(CAP, len(ok)), replace=False)]
    X, df = _X("cicids_monday", F)
    ok = np.flatnonzero(df["benign"].to_numpy())
    out["cicids_monday"] = X[rng.choice(ok, min(CAP, len(ok)), replace=False)]
    np.savez_compressed(CACHE / "extra.npz", **out)
    print("prep extra", {k: len(v) for k, v in out.items()}, flush=True)


def _load(name):
    z = np.load(CACHE / f"{name}.npz", allow_pickle=False)
    return {k: z[k] for k in z.files}


def _groups(sets):
    """Training groups (name, X, y): one per malware capture (its labelled flows) and per benign site (Normal: first
    25% only; owner: its whole TRAIN half), plus the extra benign samples."""
    rng = np.random.default_rng(SEED)
    g = []
    for n, s in sets.items():
        if n == "extra":
            for k, X in s.items():
                g.append((k, X, 0))
            continue
        for b in s["bots"]:
            m = np.flatnonzero((s["sites"] == b) & s["att"])
            g.append((f"{n}:{b}", s["X"][rng.choice(m, min(CAP, len(m)), replace=False)] if len(m) else s["X"][:0], 1))
        for k in s["normals"]:
            m = np.flatnonzero((s["sites"] == k) & (s["cal"] if n not in OWNER else (s["cal"] | s["test"])))
            g.append((f"{n}:{k}", s["X"][rng.choice(m, min(CAP, len(m)), replace=False)], 0))
    return [x for x in g if len(x[1])]


def train(groups):
    from xgboost import XGBClassifier
    X = np.concatenate([x for _, x, _ in groups])
    y = np.concatenate([np.full(len(x), c) for _, x, c in groups])
    w = np.concatenate([np.full(len(x), 1.0 / len(x)) for _, x, _ in groups])
    for c in (0, 1):  # both classes the same total weight
        w[y == c] /= w[y == c].sum()
    m = XGBClassifier(**XGB)
    m.fit(X, y, sample_weight=w * len(w))
    return m


def _thr(scores, budget):
    return float(np.quantile(scores, 1 - budget)) if len(scores) else np.inf


def _fold_eval(model, s, name, budget):
    """Per site of a held-out set: FM alerts with per-site thresholds; returns per-site dict."""
    p = model.predict_proba(s["X"])[:, 1]
    out, thrs = {}, {}
    for k in s["normals"]:
        thrs[k] = _thr(p[(s["sites"] == k) & s["cal"]], budget)
    med = float(np.median(list(thrs.values())))
    fm = np.zeros(len(p), bool)
    for k in np.unique(s["sites"]):
        m = s["sites"] == k
        fm[m] = p[m] >= thrs.get(k, med)
    al = s["e2"] | fm
    for k in s["normals"]:
        ben = (s["sites"] == k) & s["test"]
        out[f"{name}:{k}"] = {"fpr": rate((al & ben).sum(), ben.sum()), "e2_fpr": rate((s["e2"] & ben).sum(), ben.sum()),
                              "fm_only_fpr": rate((fm & ben).sum(), ben.sum()), "thr": thrs[k]}
    for b in s["bots"]:
        a = (s["sites"] == b) & s["att"]
        out[f"{name}:{b}"] = {"malware": rate((al & a).sum(), a.sum()), "e2_malware": rate((s["e2"] & a).sum(), a.sum()),
                              "fm_only_malware": rate((fm & a).sum(), a.sum()), "thr": med}
    return out


def _boot(pairs, reps=2000, seed=0):
    pairs = [(k, n) for k, n in pairs if n]
    if not pairs:
        return None
    rng = np.random.default_rng(seed)
    k, n = np.array([x[0] for x in pairs]), np.array([x[1] for x in pairs])
    i = rng.integers(0, len(pairs), (reps, len(pairs)))
    v = 100 * k[i].sum(1) / n[i].sum(1)
    return [round(float(np.percentile(v, 2.5)), 3), round(float(np.percentile(v, 97.5)), 3)]


def design():
    names = list(CTU) + list(OWNER)
    sets = {n: _load(n) for n in names}
    sets["extra"] = dict(np.load(CACHE / "extra.npz"))
    folds = {n: [n] for n in CTU}
    folds["owner"] = list(OWNER)
    per = {b: {} for b in BUDGETS}
    for f, held in folds.items():
        tr = {n: s for n, s in sets.items() if n not in held}
        model = train(_groups(tr))
        for n in held:
            for b in BUDGETS:
                per[b].update(_fold_eval(model, sets[n], n, b))
        print("fold", f, "done", flush=True)
        del model
    res = {"rule": "every held-out benign site < 5% flow FPR with E2+FM, or not above E2 where E2 >= 5%; chosen = "
                   "highest pooled held-out malware recall", "folds": folds, "grid": {}}
    for b in BUDGETS:
        v = per[b]
        mal = [x["malware"] for x in v.values() if "malware" in x]
        e2m = [x["e2_malware"] for x in v.values() if "e2_malware" in x]
        fpr = [x["fpr"] for x in v.values() if "fpr" in x]
        e2f = [x["e2_fpr"] for x in v.values() if "e2_fpr" in x]
        tot = lambda xs: rate(sum(x["k"] for x in xs), sum(x["n"] for x in xs))  # noqa: E731
        ok = all(x["fpr"]["pct"] < 5 or x["fpr"]["pct"] <= x["e2_fpr"]["pct"] for x in v.values() if "fpr" in x
                 and x["fpr"]["pct"] is not None)
        res["grid"][str(b)] = {"budget": b, "allowed": bool(ok), "per_site": v,
                               "malware_E2+FM": tot(mal), "malware_E2": tot(e2m), "fpr_E2+FM": tot(fpr), "fpr_E2": tot(e2f),
                               "capture_mean_E2+FM": round(float(np.mean([x["pct"] for x in mal])), 3),
                               "capture_mean_E2": round(float(np.mean([x["pct"] for x in e2m])), 3),
                               "boot_malware_E2+FM": _boot([(x["k"], x["n"]) for x in mal]),
                               "boot_malware_E2": _boot([(x["k"], x["n"]) for x in e2m]),
                               "boot_fpr_E2+FM": _boot([(x["k"], x["n"]) for x in fpr]),
                               "worst_site": max(((x["fpr"]["pct"], k) for k, x in v.items() if "fpr" in x
                                                  and x["fpr"]["pct"] is not None))}
        g = res["grid"][str(b)]
        print("B", b, "allowed", ok, "mal", g["malware_E2+FM"]["pct"], "(E2", g["malware_E2"]["pct"], ") mean",
              g["capture_mean_E2+FM"], "(E2", g["capture_mean_E2"], ") fpr", g["fpr_E2+FM"]["pct"], "worst",
              g["worst_site"], flush=True)
    ok = [k for k, g in res["grid"].items() if g["allowed"]]
    res["chosen"] = max(ok, key=lambda k: res["grid"][k]["malware_E2+FM"]["pct"]) if ok else None
    c = res["chosen"]
    res["design_gain_over_E2"] = bool(c is not None and res["grid"][c]["malware_E2+FM"]["pct"]
                                      > res["grid"][c]["malware_E2"]["pct"] + 1.0)
    if c is not None:
        model = train(_groups(sets))
        CACHE.mkdir(exist_ok=True)
        p = CACHE / "final_fm.pkl"
        with open(p, "wb") as fh:
            pickle.dump(model, fh)
        res["final_model_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        res["features"] = [str(x) for x in sets["ctu_r2b"]["feats"]]
    print("chosen", c, "gain", res["design_gain_over_E2"], flush=True)
    (HERE / "zero_day_r8_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "prep":
        for n in sys.argv[2:] or list(CTU) + list(OWNER):
            prep(n)
    elif cmd == "prep_extra":
        prep_extra()
    else:
        {"design": design}[cmd]()
