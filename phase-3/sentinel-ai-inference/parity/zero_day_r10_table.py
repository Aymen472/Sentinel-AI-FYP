"""Zero-day round R10 (ZERO_DAY_ROUNDS.md R10): the multi-family flow model (FM, R8 recipe) REPLACES v11m inside the
live rule: base = FM | beacon v2, low = FM(20%) | beacon v2 low, then the same E2 escalation per site.

  design : R8 leave-one-SET-out folds on _r8_cache (seen data only), B in {0.2, 0.5, 1}%, one run.
  test   : the R8 test set + owner TEST halves, once.
The live rule E2 is recomputed here with the same code from its own parts (v11m | beacon v2) so both variants use the
same flows and the same escalation call.
"""
from __future__ import annotations

import hashlib
import json
import pickle
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import host_escalation as E  # noqa: E402
import zero_day_r8_table as R8  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate, wilson  # noqa: E402

BUDGETS = [0.002, 0.005, 0.01]
LOW = 0.20
K, FRAC = 20, 0.3
CACHE = HERE / "_r10_cache"


def fm_flags(p, sites, cal, normals, budget, owner_thr=None):
    if owner_thr is not None:
        return p >= owner_thr
    thrs = {k: R8._thr(p[(sites == k) & cal], budget) for k in normals}
    med = float(np.median(list(thrs.values())))
    return p >= np.array([thrs.get(x, med) for x in sites])


def esc(sites, src, secs, base, low):
    out = base.copy()
    hosts = set()
    for s in np.unique(sites):
        m = np.flatnonzero(sites == s)
        a, h = E.escalate(src[m], secs[m], base[m], low[m], K, min_frac=FRAC)
        out[m] = a
        hosts |= {(s, x) for x in h}
    return out, hosts


def _fold_eval(p, s, name):
    e2, _ = esc(s["sites"], s["src"], s["secs"], s["vm_base"] | s["b2_base"], s["vm_low"] | s["b2_low"])
    lowf = fm_flags(p, s["sites"], s["cal"], s["normals"], LOW)
    res = {}
    for b in BUDGETS:
        basef = fm_flags(p, s["sites"], s["cal"], s["normals"], b)
        al, _ = esc(s["sites"], s["src"], s["secs"], basef | s["b2_base"], lowf | s["b2_low"])
        out = {}
        for k in s["normals"]:
            ben = (s["sites"] == k) & s["test"]
            out[f"{name}:{k}"] = {"fpr": rate((al & ben).sum(), ben.sum()), "e2_fpr": rate((e2 & ben).sum(), ben.sum())}
        for bt in s["bots"]:
            a = (s["sites"] == bt) & s["att"]
            out[f"{name}:{bt}"] = {"malware": rate((al & a).sum(), a.sum()), "e2_malware": rate((e2 & a).sum(), a.sum())}
        res[str(b)] = out
    return res


def design():
    names = list(R8.CTU) + list(R8.OWNER)
    sets = {n: R8._load(n) for n in names}
    sets["extra"] = dict(np.load(R8.CACHE / "extra.npz"))
    folds = {n: [n] for n in R8.CTU}
    folds["owner"] = list(R8.OWNER)
    per = {}
    for f, held in folds.items():
        model = R8.train(R8._groups({n: s for n, s in sets.items() if n not in held}))
        for n in held:
            p = model.predict_proba(sets[n]["X"])[:, 1]
            for key, v in _fold_eval(p, sets[n], n).items():
                per.setdefault(key, {}).update(v)
        print("fold", f, "done", flush=True)
        del model
    tot = lambda xs: rate(sum(x["k"] for x in xs), sum(x["n"] for x in xs))  # noqa: E731
    res = {"rule": "R8 rule; one run, no amendment", "folds": folds, "grid": {}}
    for key, v in per.items():
        mal = [x["malware"] for x in v.values() if "malware" in x]
        e2m = [x["e2_malware"] for x in v.values() if "e2_malware" in x]
        fpr = [x["fpr"] for x in v.values() if "fpr" in x]
        e2f = [x["e2_fpr"] for x in v.values() if "e2_fpr" in x]
        ok = all(x["fpr"]["pct"] < 5 or x["fpr"]["pct"] <= x["e2_fpr"]["pct"] for x in v.values()
                 if "fpr" in x and x["fpr"]["pct"] is not None)
        res["grid"][key] = {"budget": float(key), "allowed": bool(ok), "per_site": v, "malware_R10": tot(mal),
                            "malware_E2": tot(e2m), "fpr_R10": tot(fpr), "fpr_E2": tot(e2f),
                            "capture_mean_R10": round(float(np.mean([x["pct"] for x in mal])), 3),
                            "capture_mean_E2": round(float(np.mean([x["pct"] for x in e2m])), 3),
                            "boot_malware_R10": R8._boot([(x["k"], x["n"]) for x in mal]),
                            "boot_malware_E2": R8._boot([(x["k"], x["n"]) for x in e2m]),
                            "boot_fpr_R10": R8._boot([(x["k"], x["n"]) for x in fpr]),
                            "worst_site": max((x["fpr"]["pct"], k) for k, x in v.items() if "fpr" in x
                                              and x["fpr"]["pct"] is not None)}
        g = res["grid"][key]
        print("B", key, "allowed", ok, "mal", g["malware_R10"]["pct"], "(E2", g["malware_E2"]["pct"], ") mean",
              g["capture_mean_R10"], "(E2", g["capture_mean_E2"], ") fpr", g["fpr_R10"]["pct"], "(E2", g["fpr_E2"]["pct"],
              ") worst", g["worst_site"], flush=True)
    ok = [k for k, g in res["grid"].items() if g["allowed"]]
    res["chosen"] = max(ok, key=lambda k: (res["grid"][k]["malware_R10"]["pct"], -res["grid"][k]["fpr_R10"]["pct"])) \
        if ok else None
    c = res["chosen"]
    res["design_gain_over_E2"] = bool(c is not None and res["grid"][c]["malware_R10"]["pct"]
                                      > res["grid"][c]["malware_E2"]["pct"] + 1.0)
    if c is not None:
        CACHE.mkdir(exist_ok=True)
        model = R8.train(R8._groups(sets))
        pth = CACHE / "final_fm.pkl"
        with open(pth, "wb") as fh:
            pickle.dump(model, fh)
        res["final_model_sha256"] = hashlib.sha256(pth.read_bytes()).hexdigest()
        res["features"] = [str(x) for x in sets["ctu_r2b"]["feats"]]
    print("chosen", c, "gain", res["design_gain_over_E2"], flush=True)
    (HERE / "zero_day_r10_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    {"design": design}[sys.argv[1]]()
