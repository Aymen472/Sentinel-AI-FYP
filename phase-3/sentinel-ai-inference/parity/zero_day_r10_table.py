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


def test():
    """R8 test set + owner TEST halves, once, with the frozen B and final FM."""
    import host_window as H
    import zero_day_r3_table as R3
    import zero_day_r5_table as R5
    import zero_day_r6_table as R6
    import zero_day_r7_table as R7
    R5.evidence = lambda d, n: {}
    dz = json.loads((HERE / "zero_day_r10_design.json").read_text(encoding="utf-8"))
    assert dz["chosen"] is not None, "R10 failed at design: the test set stays unscored"
    b = float(dz["chosen"])
    pth = CACHE / "final_fm.pkl"
    assert hashlib.sha256(pth.read_bytes()).hexdigest() == dz["final_model_sha256"], "final FM changed"
    with open(pth, "rb") as fh:
        model = pickle.load(fh)
    F = dz["features"]
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R10", "budget": b, "results": {}}
    own = {n: R8._load(n) for n in R8.OWNER}
    po = {n: model.predict_proba(own[n]["X"][own[n]["cal"]])[:, 1] for n in R8.OWNER}
    thr_own = {bb: max(R8._thr(po[n], bb) for n in R8.OWNER) for bb in (b, LOW)}
    res["owner_fm_thresholds"] = {str(k): v for k, v in thr_own.items()}
    r7 = json.loads((HERE / "zero_day_r7_design.json").read_text(encoding="utf-8"))
    L, thr_sb = r7["grid"][r7["chosen"]]["L"], r7["grid"][r7["chosen"]]["thr"]
    floor = np.array([r7["floor"][f] for f in H.FEATURES])
    sbsets = {n: R6.load_cache(n) for n in ("ctu_r8",) + R8.OWNER}
    sbd = {}
    for g, W, sc, rows, fl, fmask in R7._scored(sbsets, L, floor, with_test=True):
        name = g.split(":")[0]
        x = R7._flow_alert(sc, rows, len(fl["att"]), thr_sb) & fmask
        sbd[name] = sbd.get(name, np.zeros(len(fl["att"]), bool)) | x
        res.setdefault("sb_scored_windows_share", {})[g] = round(float(sc.notna().mean()), 4)
    del sbsets
    sets = {n: R5.setup(n) for n in ("ctu_r8",) + R8.OWNER}
    r10 = {}
    for n, d in sets.items():
        X, df = R8._X(n, F)
        assert len(X) == len(d["df"])
        pr = model.predict_proba(X)[:, 1]
        del X, df
        sites, cal = np.asarray(d["sites"]).astype(str), np.asarray(d["cal"], bool)
        if n in R8.OWNER:
            basef, lowf = pr >= thr_own[b], pr >= thr_own[LOW]
        else:
            basef = fm_flags(pr, sites, cal, d["normals"], b)
            lowf = fm_flags(pr, sites, cal, d["normals"], LOW)
        parts = R5.PARTS
        R5.PARTS = ["beacon2"]
        b2b, b2l = R5.base_low(d)
        R5.PARTS = parts
        r10[n] = esc(sites, np.asarray(d["src"]).astype(str), np.asarray(d["secs"], float), basef | b2b, lowf | b2l)
        r10[n] = (r10[n][0], r10[n][1], basef | b2b)
    ct = sets["ctu_r8"]
    res["labelled"] = {k: {"attack": int((ct["att"] & (ct["sites"] == k)).sum()),
                           "benign": int((ct["df"]["benign"].to_numpy() & (ct["sites"] == k)).sum())} for k in Z.R8}
    for tag in ["no escalation", "E2 (live rule)", "E2+SB", "R10", "R10+SB", "R10 no escalation"]:
        row = {}
        for n, d in sets.items():
            if tag.startswith("R10"):
                al, hosts, base10 = r10[n]
                if tag == "R10 no escalation":
                    al, hosts = base10, set()
            else:
                al, hosts = R5.run(d, "none" if tag == "no escalation" else "E2")
            late = np.zeros(len(al), bool)
            if "SB" in tag:
                sb = sbd[n]
                late = sb & ~al
                al = al | sb
                hosts = set(hosts) | {(s_, x) for s_, x in zip(d["sites"][sb], d["src"][sb])}
            row[n] = R3.benign_cost(d, al, hosts)
            R7._add_cis(row[n], d, al)
            tm = d["test"] & np.array([x not in d["bad_hosts"] for x in d["src"]])
            row[n]["benign_hosts_any_alert"] = len({(s_, x) for s_, x in zip(d["sites"][al & tm], d["src"][al & tm])})
            if n == "ctu_r8":
                row[n].update(R3.bot_metrics(d, al))
                k_, n_ = (int(x) for x in row[n]["infected_hosts_caught"].split("/"))
                row[n]["infected_hosts_caught_wilson95"] = wilson(k_, n_)
                row[n]["live_minutes_to_first_alert"] = R6._live_minutes(d, al, late)
            if n == "lab21":
                row[n]["lab_steps"] = R3.lab_steps(d, al)
        l_, h_ = row["lab21"]["benign_flow_fpr"], row["home23"]["benign_flow_fpr"]
        row["owner_pooled_fpr"] = rate(l_["k"] + h_["k"], l_["n"] + h_["n"])
        cc = row["ctu_r8"]
        row["capture_mean_recall"] = round(float(np.mean([cc["recall_" + x]["pct"] for x in ct["bots"]])), 3)
        row["finish_line_flow_level"] = bool(cc["botnet_flow_recall"]["pct"] > 95 and cc["benign_flow_fpr"]["pct"] < 5
                                             and row["owner_pooled_fpr"]["pct"] < 5 and len(row["lab21"]["lab_steps"]) == 5)
        res["results"][tag] = row
        print(tag, cc["botnet_flow_recall"]["pct"], row["capture_mean_recall"], cc["benign_flow_fpr"]["pct"],
              row["owner_pooled_fpr"]["pct"], row["lab21"]["lab_steps"], flush=True)
    (HERE / "zero_day_r10_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    bots = ct["bots"]
    lines = ["| Variant | Malware flows (capture bootstrap 95%) | Mean over captures | per capture (" +
             " / ".join(x.split("_")[2] for x in bots) + ") | Infected hosts | Minutes to first alert | Normal FPR "
             "(capture bootstrap 95%) | Normal hosts escalated / any alert | Owner FPR | Lab steps |", "|" + "---|" * 10]
    for k, r in res["results"].items():
        cc = r["ctu_r8"]
        mins = list(cc["live_minutes_to_first_alert"].values())
        bb, fb = cc.get("botnet_recall_capture_bootstrap") or {}, cc.get("benign_flow_fpr_capture_bootstrap") or {}
        lines.append(f"| {k} | {pc(cc['botnet_flow_recall'])} ({bb.get('ci95')}) | {r['capture_mean_recall']}% | "
                     f"{' / '.join(pc(cc['recall_' + x]) for x in bots)} | {cc['infected_hosts_caught']} | "
                     f"{', '.join('-' if v is None else str(v) for v in mins)} | {pc(cc['benign_flow_fpr'])} "
                     f"({fb.get('ci95')}) | {cc['benign_hosts_escalated']} / {cc['benign_hosts_any_alert']} of "
                     f"{cc['benign_hosts']} | {pc(r['owner_pooled_fpr'])} | {', '.join(r['lab21']['lab_steps'])} |")
    (HERE / "zero_day_r10_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    {"design": design, "test": test}[sys.argv[1]]()
