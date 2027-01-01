"""Zero-day round R12 (ZERO_DAY_R12_PREREG.md).

Arm A: base = FM(B) | beacon v2, low = FM(20%) | beacon v2 low, E2 escalation (R10 design, R8 malware now in training).
Arm B: base = FM(B_A) | v11m(b_v) | beacon v2, low = FM(20%) | v11m(20%) | beacon v2 low, same escalation.
  prep SET : SEEN set -> _r12_cache/<set>.npz (features, labels, beacon v2 base/low, v11m scores)
  design   : leave-one-SET-out, one run, arm A then arm B; final FM frozen with its SHA-256
  test     : the unseen R11 set + owner TEST halves, once
Memory: only the training samples and one held-out set are in memory at a time; the training samples are drawn in the
same order and with the same generator as zero_day_r8_table._groups, so the models are the same as loading all sets.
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
import zero_day_r10_table as R10  # noqa: E402
import zero_day_r8_table as R8  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import alert, rate, site_thr, wilson  # noqa: E402

CACHE = HERE / "_r12_cache"
SETS = R8.CTU + ("ctu_r8",)
OWNER = R8.OWNER
NAMES = list(SETS) + list(OWNER)
B_GRID = [0.002, 0.005, 0.01]
BV_GRID = [0.0005, 0.001, 0.002, 0.005, 0.01]
LOW = 0.20
VM_LIVE = 0.01
TEST = "ctu_r11"


def _r5():
    import zero_day_r5_table as R5
    R5.evidence = lambda d, n: {}
    return R5


def _beacon(R5, d):
    parts = R5.PARTS
    R5.PARTS = ["beacon2"]
    b, lo = R5.base_low(d)
    R5.PARTS = parts
    return b, lo


def prep(name):
    R5 = _r5()
    CACHE.mkdir(exist_ok=True)
    F = R8.feats()
    d = R5.setup(name, half="train" if name in OWNER else "test")
    b2b, b2l = _beacon(R5, d)
    sc, _, op = d["S"]["v11m"]
    X, df = R8._X(name, F)
    assert len(X) == len(d["df"]), (len(X), len(d["df"]))
    sites = np.asarray(d["sites"]).astype(str)
    att = np.asarray(d["att"], bool)
    if name in OWNER:  # owner TRAIN half only; lab attack flows left out (as R8)
        keep = df["half"].eq("train").to_numpy() & ~att
        normals = [name]
    else:
        keep = ~np.isin(sites, list(R8.EXCLUDE))
        normals = list(d["normals"])
    np.savez_compressed(CACHE / f"{name}.npz", X=X[keep], att=att[keep], sites=sites[keep],
                        cal=np.asarray(d["cal"], bool)[keep], test=np.asarray(d["test"], bool)[keep],
                        src=np.asarray(d["src"]).astype(str)[keep], secs=np.asarray(d["secs"], float)[keep],
                        b2_base=b2b[keep], b2_low=b2l[keep], vm_sc=np.asarray(sc, float)[keep], vm_op=np.array(op),
                        normals=np.array(normals), bots=np.array([b for b in d["bots"] if b not in R8.EXCLUDE]),
                        feats=np.array(F))
    print("prep", name, int(keep.sum()), "flows", int(att[keep].sum()), "malware", flush=True)


def _load(n):
    if n == "extra":
        return dict(np.load(R8.CACHE / "extra.npz"))
    z = np.load(CACHE / f"{n}.npz", allow_pickle=False)
    return {k: z[k] for k in z.files}


def groups_lazy(names):
    """Same groups, order and generator as R8._groups({n: sets[n] for n in names}), one set loaded at a time."""
    rng = np.random.default_rng(R8.SEED)
    g = []
    for n in names:
        s = _load(n)
        if n == "extra":
            for k, X in s.items():
                g.append((k, X, 0))
            continue
        for b in s["bots"]:
            m = np.flatnonzero((s["sites"] == b) & s["att"])
            g.append((f"{n}:{b}", s["X"][rng.choice(m, min(R8.CAP, len(m)), replace=False)].copy() if len(m)
                      else s["X"][:0], 1))
        for k in s["normals"]:
            m = np.flatnonzero((s["sites"] == k) & (s["cal"] if n not in OWNER else (s["cal"] | s["test"])))
            g.append((f"{n}:{k}", s["X"][rng.choice(m, min(R8.CAP, len(m)), replace=False)].copy(), 0))
        del s
    return [x for x in g if len(x[1])]


def vm_flags(sc, op, sites, cal, normals, budget):
    out = np.zeros(len(sc), bool)
    ths = {}
    for s in normals:
        m = sites == s
        ths[s] = site_thr(sc, cal & m, budget, op)
        out[m] |= alert(sc[m], ths[s], op)
    med = float(np.median(list(ths.values())))
    for s in np.unique(sites):
        if s not in ths:
            m = sites == s
            out[m] |= alert(sc[m], med, op)
    return out


def variants(p, s, b_a=None):
    """Alerts for E2, arm A (each B) and arm B (each b_v, with B_A) on one held-out set."""
    sites, cal, normals = s["sites"], s["cal"], list(s["normals"])
    op = str(s["vm_op"])
    vml, vmlo = (vm_flags(s["vm_sc"], op, sites, cal, normals, x) for x in (VM_LIVE, LOW))
    fm_lo = R10.fm_flags(p, sites, cal, normals, LOW)
    out = {"E2": R10.esc(sites, s["src"], s["secs"], vml | s["b2_base"], vmlo | s["b2_low"])[0]}
    for b in B_GRID:
        fb = R10.fm_flags(p, sites, cal, normals, b)
        out[f"A:{b}"] = R10.esc(sites, s["src"], s["secs"], fb | s["b2_base"], fm_lo | s["b2_low"])[0]
    if b_a is not None:
        fb = R10.fm_flags(p, sites, cal, normals, b_a)
        for bv in BV_GRID:
            vb = vm_flags(s["vm_sc"], op, sites, cal, normals, bv)
            out[f"B:{bv}"] = R10.esc(sites, s["src"], s["secs"], fb | vb | s["b2_base"], fm_lo | vmlo | s["b2_low"])[0]
    return out


def _rows(s, name, al):
    r = {}
    for k in s["normals"]:
        ben = (s["sites"] == k) & s["test"]
        r[f"{name}:{k}"] = {"kind": "benign", **{v: rate((a & ben).sum(), ben.sum()) for v, a in al.items()}}
    for b in s["bots"]:
        m = (s["sites"] == b) & s["att"]
        r[f"{name}:{b}"] = {"kind": "malware", **{v: rate((a & m).sum(), m.sum()) for v, a in al.items()}}
    return r


def lab_steps_fold(model, F, b_a):
    """Lab 21 Dec attack flows (seen): owner-fold FM, lab TRAIN-half calibration; steps caught per variant."""
    import zero_day_r3_table as R3
    R5 = _r5()
    d = R5.setup("lab21", half="train")
    X, _ = R8._X("lab21", F)
    p = model.predict_proba(X)[:, 1]
    del X
    b2b, b2l = _beacon(R5, d)
    sc, _, op = d["S"]["v11m"]
    s = {"sites": np.asarray(d["sites"]).astype(str), "cal": np.asarray(d["cal"], bool), "normals": ["lab21"],
         "src": np.asarray(d["src"]).astype(str), "secs": np.asarray(d["secs"], float), "b2_base": b2b, "b2_low": b2l,
         "vm_sc": np.asarray(sc, float), "vm_op": np.array(op)}
    return {v: R3.lab_steps(d, a) for v, a in variants(p, s, b_a).items()}


def _summ(per, v):
    mal = [x[v] for x in per.values() if x["kind"] == "malware" and v in x]
    ben = [x[v] for x in per.values() if x["kind"] == "benign" and v in x]
    tot = lambda xs: rate(sum(x["k"] for x in xs), sum(x["n"] for x in xs))  # noqa: E731
    return {"malware": tot(mal), "malware_boot95": R8._boot([(x["k"], x["n"]) for x in mal]),
            "capture_mean": round(float(np.mean([x["pct"] for x in mal])), 3),
            "benign_fpr": tot(ben), "benign_boot95": R8._boot([(x["k"], x["n"]) for x in ben]),
            "worst_site": max(((x[v]["pct"], k) for k, x in per.items() if x["kind"] == "benign" and v in x
                               and x[v]["pct"] is not None), default=None)}


def _allowed(per, v):
    return all(x[v]["pct"] < 5 or x[v]["pct"] <= x["E2"]["pct"] for x in per.values()
               if x["kind"] == "benign" and x[v]["pct"] is not None)


def design():
    F = [str(x) for x in _load(SETS[0])["feats"]]
    folds = {n: [n] for n in SETS}
    folds["owner"] = list(OWNER)
    order = NAMES + ["extra"]
    CACHE.mkdir(exist_ok=True)
    lab = {}
    for f, held in folds.items():
        model = R8.train(groups_lazy([n for n in order if n not in held]))
        for n in held:
            s = _load(n)
            np.save(CACHE / f"fold_p_{n}.npy", model.predict_proba(s["X"])[:, 1].astype(np.float64))
            del s
        if f == "owner":
            with open(CACHE / "owner_fold_fm.pkl", "wb") as fh:
                pickle.dump(model, fh)
        print("fold", f, "done", flush=True)
        del model
    res = {"prereg": "ZERO_DAY_R12_PREREG.md", "folds": folds, "arm_A": {}, "arm_B": {}}
    per = {}
    for n in NAMES:
        s = _load(n)
        per.update(_rows(s, n, variants(np.load(CACHE / f"fold_p_{n}.npy"), s)))
        del s
    with open(CACHE / "owner_fold_fm.pkl", "rb") as fh:
        omodel = pickle.load(fh)
    lab = lab_steps_fold(omodel, F, None)
    for b in B_GRID:
        v = f"A:{b}"
        res["arm_A"][str(b)] = {"allowed": _allowed(per, v), "lab_steps": lab[v], **_summ(per, v)}
    res["E2"] = {**_summ(per, "E2"), "lab_steps": lab["E2"]}
    ok = [b for b in B_GRID if res["arm_A"][str(b)]["allowed"]]
    b_a = max(ok, key=lambda b: (res["arm_A"][str(b)]["malware"]["pct"], -res["arm_A"][str(b)]["benign_fpr"]["pct"])) \
        if ok else None
    res["arm_A_chosen"] = b_a
    if b_a is not None:
        perb = {}
        for n in NAMES:
            s = _load(n)
            perb.update(_rows(s, n, variants(np.load(CACHE / f"fold_p_{n}.npy"), s, b_a)))
            del s
        labb = lab_steps_fold(omodel, F, b_a)
        for bv in BV_GRID:
            v = f"B:{bv}"
            allowed = _allowed(perb, v) and len(labb[v]) == 5
            res["arm_B"][str(bv)] = {"allowed": allowed, "fpr_rule": _allowed(perb, v), "lab_steps": labb[v],
                                     **_summ(perb, v)}
        okb = [bv for bv in BV_GRID if res["arm_B"][str(bv)]["allowed"]]
        res["arm_B_chosen"] = max(okb, key=lambda bv: (res["arm_B"][str(bv)]["malware"]["pct"],
                                                       -res["arm_B"][str(bv)]["benign_fpr"]["pct"])) if okb else None
        per.update({k: {**per[k], **{kk: vv for kk, vv in x.items() if kk.startswith("B:")}} for k, x in perb.items()})
    else:
        res["arm_B_chosen"] = None
    res["per_site"] = per
    for arm in ("arm_A", "arm_B"):
        for k, g in res[arm].items():
            print(arm, k, "allowed", g["allowed"], "mal", g["malware"]["pct"], g["malware_boot95"], "mean",
                  g["capture_mean"], "fpr", g["benign_fpr"]["pct"], "worst", g["worst_site"], "lab", g["lab_steps"],
                  flush=True)
    print("E2", res["E2"]["malware"]["pct"], res["E2"]["capture_mean"], res["E2"]["benign_fpr"]["pct"],
          res["E2"]["lab_steps"], "chosen A", b_a, "B", res["arm_B_chosen"], flush=True)
    if b_a is not None:
        model = R8.train(groups_lazy(order))
        pth = CACHE / "final_fm.pkl"
        with open(pth, "wb") as fh:
            pickle.dump(model, fh)
        res["final_model_sha256"] = hashlib.sha256(pth.read_bytes()).hexdigest()
        res["features"] = F
    (HERE / "zero_day_r12_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def equiv_check():
    """groups_lazy gives the same groups as R8._groups with all sets loaded (small sets, exact array equality)."""
    names = ["ctu_r2b", "home23", "extra"]
    a = groups_lazy(names)
    b = R8._groups({n: _load(n) for n in names})
    same = len(a) == len(b) and all(x[0] == y[0] and x[2] == y[2] and np.array_equal(x[1], y[1]) for x, y in zip(a, b))
    return same, len(a)


def run_design():
    """Detached, gated: prep every SEEN set, the equivalence check, then the single design run (zero_day_r12.log)."""
    import traceback
    import zero_day_r6_gate as G
    import zero_day_r11_table as R11
    G.LOG, G.MIN_MB = HERE / "zero_day_r12.log", 700
    G.CORE |= R11.PERMANENT
    try:
        for n in NAMES:
            if not (CACHE / f"{n}.npz").exists():
                G.wait_ok(f"prep_{n}")
                prep(n)
                G.log(f"prep_{n}: done")
        same, k = equiv_check()
        G.log(f"equivalence lazy vs all-loaded groups: {same} ({k} groups)")
        if not same:
            G.log("STOP: lazy groups differ")
            return
        G.wait_ok("design")
        G.log("design: start")
        design()
        G.log("ZERO_DAY_R12_DESIGN_DONE")
    except Exception:
        G.log("STOP: " + traceback.format_exc().replace("\n", " | ")[-1500:])


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "prep":
        for n in sys.argv[2:] or NAMES:
            prep(n)
    elif cmd == "design":
        design()
    elif cmd == "run_design":
        run_design()
    else:
        raise SystemExit("usage: prep [SET...] | design | test")
