"""Zero-day round R14 (ZERO_DAY_R14_PREREG.md), round 14 of R1-R14.

Frozen R12 flow model (FM) in the R12 arm-A rule, with per-network FM thresholds learned from the first L minutes of
each network's own traffic (no labels read). FPR only after the learning window; networks with < 30 min after it are
listed as not assessable. Malware captures: primary = median of the normals' learned thresholds; secondary = learned
from their own first L minutes (learned while infected).
  design      : seen data, one run (R12 fold scores + R11 set scored by the R12 final FM)
  test        : the unseen R14 set + owner TEST halves, once
  run_design  : gated, detached (zero_day_r14.log)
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
import zero_day_r12_table as R12  # noqa: E402
import zero_day_r8_table as R8  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate, wilson  # noqa: E402

C12, C13 = HERE / "_r12_cache", HERE / "_r13_cache"
FINAL_SHA = "881f4fbf717a1341745ca80b4ecb4e5e4b5b3f4f0de55bd9b86842af5fb016bf"
B_GRID = [0.002, 0.005, 0.01]
L_GRID = [30, 60]
LOW = 0.20
MIN_AFTER_S = 1800.0
BLOCK_S = 1800.0
TEST = "ctu_r14"
ROUND = "R14 of R1-R14"


def _npz(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def _final():
    pth = C12 / "final_fm.pkl"
    assert hashlib.sha256(pth.read_bytes()).hexdigest() == FINAL_SHA, "R12 final FM changed"
    with open(pth, "rb") as fh:
        return pickle.load(fh)


def learn(p, sites, secs, L, budgets, learn_mask=None):
    """Per site: thresholds from the first L minutes (of learn_mask flows if given). Returns {site: (t_end, [thr])}."""
    out = {}
    for s in np.unique(sites):
        m = sites == s
        lm = m if learn_mask is None else (m & learn_mask)
        if not lm.any():
            continue
        t_end = float(np.nanmin(secs[lm])) + 60.0 * L
        w = lm & (secs <= t_end)
        out[s] = (t_end, [R8._thr(p[w], b) for b in budgets])
    return out


def r14_alerts(p, s, L, b, normals, own_sites=(), learn_mask=None):
    """R14 alerts: normals and own_sites use their own learned thresholds, the rest the median of the normals'."""
    sites, secs = s["sites"], s["secs"]
    th = learn(p, sites, secs, L, (b, LOW), learn_mask)
    med = [float(np.median([th[n][1][i] for n in normals if n in th])) for i in (0, 1)]
    tb, tl = np.empty(len(p)), np.empty(len(p))
    for x in np.unique(sites):
        m = sites == x
        own = x in normals or x in own_sites
        tb[m], tl[m] = (th[x][1] if own and x in th else med)
    al = R10.esc(sites, s["src"], secs, (p >= tb) | s["b2_base"], (p >= tl) | s["b2_low"])
    return al, th


def after_mask(sites, secs, th, site):
    m = sites == site
    t_end = th[site][0]
    ok = bool(np.nanmax(secs[m]) - t_end >= MIN_AFTER_S)
    return m & (secs > t_end), ok


def block_boot(al, mask, secs):
    t = secs[mask]
    if not len(t):
        return None
    blk = ((t - t.min()) // BLOCK_S).astype(int)
    a = al[mask]
    return R8._boot([(int(a[blk == i].sum()), int((blk == i).sum())) for i in np.unique(blk)])


def _design_set(n):
    if n == "ctu_r11":
        s = _npz(C13 / "ctu_r11.npz")
        p = _final().predict_proba(s["X"])[:, 1]
    else:
        s = _npz(C12 / f"{n}.npz")
        p = np.load(C12 / f"fold_p_{n}.npy")
    return s, p


def design():
    names = list(R12.SETS) + ["ctu_r11"] + list(R12.OWNER)
    res = {"prereg": "ZERO_DAY_R14_PREREG.md", "round": ROUND, "per_network": {}, "malware": {}, "variants": {}}
    rows = {}
    for n in names:
        s, p = _design_set(n)
        normals = list(s["normals"])
        e2 = R12.variants(p, s)["E2"]
        for L in L_GRID:
            for b in B_GRID:
                v = f"L{L}:B{b}"
                (al, _), th = r14_alerts(p, s, L, b, normals)
                for k in normals:
                    am, ok = after_mask(s["sites"], s["secs"], th, k)
                    rows.setdefault(f"{n}:{k}", {"kind": "benign"})[v] = {
                        "assessable": ok, **rate((al & am).sum(), am.sum())}
                    rows[f"{n}:{k}"].setdefault(f"E2@L{L}", rate((e2 & am).sum(), am.sum()))
                bots = [x for x in s["bots"]]
                for x in bots:
                    m = (s["sites"] == x) & s["att"]
                    rows.setdefault(f"{n}:{x}", {"kind": "malware"})[v] = rate((al & m).sum(), m.sum())
                    rows[f"{n}:{x}"].setdefault("E2", rate((e2 & m).sum(), m.sum()))
                if bots:  # learned while infected: each malware capture learns from its own first L minutes
                    (ali, _), thi = r14_alerts(p, s, L, b, normals, own_sites=bots)
                    for x in bots:
                        am, ok = after_mask(s["sites"], s["secs"], thi, x)
                        am &= s["att"]
                        rows[f"{n}:{x}"][v + ":self"] = {"assessable": ok, **rate((ali & am).sum(), am.sum())}
        del s, p
        print("design set", n, "done", flush=True)
    with open(C12 / "owner_fold_fm.pkl", "rb") as fh:
        omodel = pickle.load(fh)
    lab = lab_steps(omodel)
    for L in L_GRID:
        for b in B_GRID:
            v = f"L{L}:B{b}"
            ben = [x[v] for x in rows.values() if x["kind"] == "benign" and x[v]["assessable"]]
            mal = [x[v] for x in rows.values() if x["kind"] == "malware"]
            selfm = [x[v + ":self"] for x in rows.values() if x["kind"] == "malware" and x[v + ":self"]["n"]]
            tot = lambda xs: rate(sum(y["k"] for y in xs), sum(y["n"] for y in xs))  # noqa: E731
            worst = max(((x[v]["pct"], k) for k, x in rows.items() if x["kind"] == "benign" and x[v]["assessable"]
                         and x[v]["pct"] is not None), default=None)
            res["variants"][v] = {
                "allowed": all(y["pct"] is not None and y["pct"] <= 5 for y in ben),
                "malware": tot(mal), "malware_boot95": R8._boot([(y["k"], y["n"]) for y in mal]),
                "capture_mean": round(float(np.mean([y["pct"] for y in mal])), 3),
                "learned_while_infected": tot(selfm), "benign_fpr_after_learning": tot(ben),
                "benign_boot95": R8._boot([(y["k"], y["n"]) for y in ben]), "worst_network": worst,
                "not_assessable": sorted(k for k, x in rows.items() if x["kind"] == "benign" and not x[v]["assessable"]),
                "lab_steps": lab[v]}
    e2m = [x["E2"] for x in rows.values() if x["kind"] == "malware"]
    res["E2"] = {"malware": rate(sum(y["k"] for y in e2m), sum(y["n"] for y in e2m)), "lab_steps": lab["E2"]}
    ok = [v for v, g in res["variants"].items() if g["allowed"]]
    res["chosen"] = max(ok, key=lambda v: (res["variants"][v]["malware"]["pct"],
                                           -res["variants"][v]["benign_fpr_after_learning"]["pct"],
                                           int(v.split(":")[0][1:]))) if ok else None
    res["per_network"] = rows
    for v, g in res["variants"].items():
        print(ROUND, v, "allowed", g["allowed"], "mal", g["malware"]["pct"], g["malware_boot95"], "mean",
              g["capture_mean"], "self", g["learned_while_infected"]["pct"], "fpr",
              g["benign_fpr_after_learning"]["pct"], "worst", g["worst_network"], "lab", g["lab_steps"],
              "not assessable", g["not_assessable"], flush=True)
    print("E2", res["E2"], "chosen", res["chosen"], flush=True)
    (HERE / "zero_day_r14_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def _lab_s(d, p):
    R5 = R12._r5()
    b2b, b2l = R12._beacon(R5, d)
    return {"sites": np.asarray(d["sites"]).astype(str), "secs": np.asarray(d["secs"], float),
            "src": np.asarray(d["src"]).astype(str), "b2_base": b2b, "b2_low": b2l}


def lab_steps(model, variants=None):
    """A1-A5 on the 21 Dec lab: thresholds from the lab's first L minutes of ALL traffic (attacks inside)."""
    import zero_day_r3_table as R3
    R5 = R12._r5()
    d = R5.setup("lab21", half="train")
    X, _ = R8._X("lab21", R8.feats())
    p = model.predict_proba(X)[:, 1]
    del X
    s = _lab_s(d, p)
    out = {"E2": R3.lab_steps(d, R5.run(d, "E2")[0])}
    for L in L_GRID:
        for b in B_GRID:
            v = f"L{L}:B{b}"
            if variants is None or v in variants:
                (al, _), _ = r14_alerts(p, s, L, b, ["lab21"])
                out[v] = R3.lab_steps(d, al)
    return out


def test():
    import zero_day_r3_table as R3
    import zero_day_r11_table as R11
    dz = json.loads((HERE / "zero_day_r14_design.json").read_text(encoding="utf-8"))
    assert dz["chosen"] is not None, "R14 failed at design: the test set stays unscored"
    v = dz["chosen"]
    L, b = int(v.split(":")[0][1:]), float(v.split(":")[1][1:])
    model = _final()
    R5 = R12._r5()
    res = {"prereg": "ZERO_DAY_R14_PREREG.md", "round": ROUND, "chosen": v, "networks": {}, "malware": {}}
    d = R5.setup(TEST)
    X, _ = R8._X(TEST, R8.feats())
    assert len(X) == len(d["df"])
    p = model.predict_proba(X)[:, 1]
    del X
    s = _lab_s(d, p)
    normals, bots = list(d["normals"]), list(d["bots"])
    (al, hosts), th = r14_alerts(p, s, L, b, normals)
    (ali, _), thi = r14_alerts(p, s, L, b, normals, own_sites=bots)
    e2 = R5.run(d, "E2")[0]
    att = np.asarray(d["att"], bool)
    for k in normals:
        am, ok = after_mask(s["sites"], s["secs"], th, k)
        res["networks"][k] = {"assessable": ok, "R14": {**rate((al & am).sum(), am.sum()),
                                                        "block_boot95": block_boot(al, am, s["secs"])},
                              "E2": {**rate((e2 & am).sum(), am.sum()), "block_boot95": block_boot(e2, am, s["secs"])}}
    for x in bots:
        m = (s["sites"] == x) & att
        am, ok = after_mask(s["sites"], s["secs"], thi, x)
        res["malware"][x] = {"R14": rate((al & m).sum(), m.sum()), "E2": rate((e2 & m).sum(), m.sum()),
                             "R14_learned_while_infected": {"assessable": ok, **rate((ali & am & att).sum(),
                                                                                     (am & att).sum())}}
    for tag, a in (("R14", al), ("E2", e2)):
        bm = R3.bot_metrics(d, a)
        k_, n_ = (int(y) for y in bm["infected_hosts_caught"].split("/"))
        res[f"{tag}_pooled_malware"] = bm["botnet_flow_recall"]
        res[f"{tag}_hosts"] = {"caught": bm["infected_hosts_caught"], "wilson95": wilson(k_, n_)}
        pr = [(int((a & att & (s["sites"] == x)).sum()), int((att & (s["sites"] == x)).sum())) for x in bots]
        res[f"{tag}_malware_boot95"] = R8._boot(pr)
        rec = [100 * k / n for k, n in pr if n]
        res[f"{tag}_capture_mean"] = round(float(np.mean(rec)), 3)
        res[f"{tag}_capture_mean_boot95"] = R11._boot_mean(rec)
    wi = [res["malware"][x]["R14_learned_while_infected"] for x in bots]
    res["R14_learned_while_infected_pooled"] = rate(sum(y["k"] for y in wi), sum(y["n"] for y in wi))
    # owner networks: learn from the TRAIN half's first L minutes, FPR on the TEST half
    for n in R12.OWNER:
        dd = R5.setup(n)
        X, df = R8._X(n, R8.feats())
        pp = model.predict_proba(X)[:, 1]
        del X
        so = _lab_s(dd, pp)
        (ao, _), _ = r14_alerts(pp, so, L, b, [n], learn_mask=df["half"].eq("train").to_numpy())
        eo = R5.run(dd, "E2")[0]
        tm = np.asarray(dd["test"], bool)
        res["networks"][n] = {"assessable": True, "R14": {**rate((ao & tm).sum(), tm.sum()),
                                                          "block_boot95": block_boot(ao, tm, so["secs"])},
                              "E2": {**rate((eo & tm).sum(), tm.sum()), "block_boot95": block_boot(eo, tm, so["secs"])}}
        if n == "lab21":
            (afull, _), _ = r14_alerts(pp, so, L, b, [n])
            res["lab_steps"] = {"R14": R3.lab_steps(dd, afull), "E2": R3.lab_steps(dd, eo)}
    for tag in ("R14", "E2"):
        l_, h_ = res["networks"]["lab21"][tag], res["networks"]["home23"][tag]
        res[f"{tag}_owner_pooled"] = rate(l_["k"] + h_["k"], l_["n"] + h_["n"])
    ass = [x["R14"]["pct"] for x in res["networks"].values() if x["assessable"]]
    res["every_network_at_or_below_5"] = bool(all(y is not None and y <= 5 for y in ass))
    res["target_met"] = bool(res["R14_pooled_malware"]["pct"] > 95 and res["every_network_at_or_below_5"])
    res["not_assessable"] = [k for k, x in res["networks"].items() if not x["assessable"]]
    (HERE / "zero_day_r14_table.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    lines = [f"**{ROUND}**, chosen {v}", "",
             "| Rule | Malware flows (95%) | Mean over captures (95%) | " + " / ".join(x.split("_")[2] for x in bots) +
             " | Infected hosts | Learned while infected |", "|---|---|---|---|---|---|"]
    for tag in ("E2", "R14"):
        lines.append(f"| {tag} | {pc(res[tag + '_pooled_malware'])} ({res[tag + '_malware_boot95']}) | "
                     f"{res[tag + '_capture_mean']}% ({res[tag + '_capture_mean_boot95']}) | "
                     f"{' / '.join(pc(res['malware'][x][tag]) for x in bots)} | {res[tag + '_hosts']['caught']} | "
                     f"{pc(res['R14_learned_while_infected_pooled']) if tag == 'R14' else '-'} |")
    lines += ["", "| Network (FPR after learning) | E2 (95% block range) | R14 (95% block range) | Assessable |",
              "|---|---|---|---|"]
    for k, x in res["networks"].items():
        lines.append(f"| {k} | {pc(x['E2'])} ({x['E2']['block_boot95']}) | {pc(x['R14'])} "
                     f"({x['R14']['block_boot95']}) | {x['assessable']} |")
    lines += ["", f"Owner pooled: E2 {pc(res['E2_owner_pooled'])}, R14 {pc(res['R14_owner_pooled'])}. "
              f"Lab steps: E2 {res['lab_steps']['E2']}, R14 {res['lab_steps']['R14']}. "
              f"Every network <= 5%: {res['every_network_at_or_below_5']}. Target met: {res['target_met']}."]
    (HERE / "zero_day_r14_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def run_design():
    import traceback
    import zero_day_r6_gate as G
    import zero_day_r11_table as R11
    G.LOG, G.MIN_MB = HERE / "zero_day_r14.log", 700
    G.CORE |= R11.PERMANENT
    try:
        G.wait_ok("design")
        G.log("design: start")
        design()
        G.log("ZERO_DAY_R14_DESIGN_DONE")
    except Exception:
        G.log("STOP: " + traceback.format_exc().replace("\n", " | ")[-1500:])


if __name__ == "__main__":
    {"design": design, "test": test, "run_design": run_design}[sys.argv[1]]()
