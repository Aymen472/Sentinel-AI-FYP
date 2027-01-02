"""Zero-day round R13 (ZERO_DAY_R13_PREREG.md, amendment A).

R13 arm: base = FM(B) | beacon v2 | SCAN(K), low = FM(20%) | beacon v2 low, E2 escalation.
FM is trained on all SEEN sets, now including the R11 set (P2P host CTU-Normal-12).
SCAN(K): a source host that opens flows to >= K distinct destination ports on one destination IP within 60 s; every
flow of that host to that destination in that window is flagged.
  prep SET    : SEEN set -> _r13_cache/<set>.npz (R12 fields + SCAN flags for each K)
  design      : leave-one-SET-out, one run; final FM frozen with its SHA-256; CTU-Normal-12 half-split diagnostic
  test        : the unseen R13 set + owner TEST halves, once
  run_design  : gated, detached: prep every SEEN set, then design (zero_day_r13.log)
Reuses zero_day_r12_table (same model, training samples, calibration and escalation).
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
import zero_day_r10_table as R10  # noqa: E402
import zero_day_r12_table as R12  # noqa: E402
import zero_day_r8_table as R8  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate, wilson  # noqa: E402

CACHE = HERE / "_r13_cache"
R12.CACHE = CACHE  # R12._load / groups_lazy read the R13 cache
SETS = R8.CTU + ("ctu_r8", "ctu_r11")
OWNER = R8.OWNER
NAMES = list(SETS) + list(OWNER)
B_GRID = [0.002, 0.005, 0.01]
K_GRID = [10, 20, 50]
WIN_S = 60.0
LOW = R12.LOW
TEST = "ctu_r13"
N12 = ("ctu_r11", "normal_12")


def scan_flags(src, dst, dport, secs, ks=K_GRID, win=WIN_S):
    """dict K -> bool per flow (SCAN rule)."""
    n = len(src)
    out = {k: np.zeros(n, bool) for k in ks}
    df = pd.DataFrame({"s": src, "d": dst, "p": dport, "t": secs, "i": np.arange(n)}).dropna(subset=["t"])
    nu = df.groupby(["s", "d"], sort=False)["p"].transform("nunique")
    df = df[nu >= min(ks)]
    for _, g in df.groupby(["s", "d"], sort=False):
        g = g.sort_values("t", kind="stable")
        t, p, idx = g["t"].to_numpy(), g["p"].to_numpy(), g["i"].to_numpy()
        cnt, lo, distinct = {}, 0, 0
        diff = {k: np.zeros(len(t) + 1, np.int32) for k in ks}
        for j in range(len(t)):
            cnt[p[j]] = cnt.get(p[j], 0) + 1
            distinct += cnt[p[j]] == 1
            while t[j] - t[lo] > win:
                cnt[p[lo]] -= 1
                distinct -= cnt[p[lo]] == 0
                lo += 1
            for k in ks:
                if distinct >= k:
                    diff[k][lo] += 1
                    diff[k][j + 1] -= 1
        for k in ks:
            m = np.cumsum(diff[k][:-1]) > 0
            out[k][idx[m]] = True
    return out


def _scan_d(d):
    dport = pd.to_numeric(d["df"]["Dst Port"], errors="coerce").fillna(-1).astype(int).to_numpy()
    return scan_flags(np.asarray(d["src"]).astype(str), np.asarray(d["dst"]).astype(str), dport,
                      np.asarray(d["secs"], float))


def prep(name):
    R5 = R12._r5()
    CACHE.mkdir(exist_ok=True)
    F = R8.feats()
    d = R5.setup(name, half="train" if name in OWNER else "test")
    b2b, b2l = R12._beacon(R5, d)
    sc, _, op = d["S"]["v11m"]
    X, df = R8._X(name, F)
    assert len(X) == len(d["df"]), (len(X), len(d["df"]))
    sites = np.asarray(d["sites"]).astype(str)
    att = np.asarray(d["att"], bool)
    if name in OWNER:
        keep = df["half"].eq("train").to_numpy() & ~att
        normals = [name]
    else:
        keep = ~np.isin(sites, list(R8.EXCLUDE))
        normals = list(d["normals"])
    sf = _scan_d(d)
    np.savez_compressed(CACHE / f"{name}.npz", X=X[keep], att=att[keep], sites=sites[keep],
                        cal=np.asarray(d["cal"], bool)[keep], test=np.asarray(d["test"], bool)[keep],
                        src=np.asarray(d["src"]).astype(str)[keep], secs=np.asarray(d["secs"], float)[keep],
                        b2_base=b2b[keep], b2_low=b2l[keep], vm_sc=np.asarray(sc, float)[keep], vm_op=np.array(op),
                        normals=np.array(normals), bots=np.array([b for b in d["bots"] if b not in R8.EXCLUDE]),
                        feats=np.array(F), **{f"scan_{k}": v[keep] for k, v in sf.items()})
    print("prep", name, int(keep.sum()), "flows", int(att[keep].sum()), "malware",
          {k: int(v[keep].sum()) for k, v in sf.items()}, "scan flags", flush=True)


def variants(p, s):
    sites, cal, normals = s["sites"], s["cal"], list(s["normals"])
    op = str(s["vm_op"])
    vml, vmlo = (R12.vm_flags(s["vm_sc"], op, sites, cal, normals, x) for x in (R12.VM_LIVE, LOW))
    fm_lo = R10.fm_flags(p, sites, cal, normals, LOW)
    out = {"E2": R10.esc(sites, s["src"], s["secs"], vml | s["b2_base"], vmlo | s["b2_low"])[0]}
    for b in B_GRID:
        fb = R10.fm_flags(p, sites, cal, normals, b)
        for k in K_GRID:
            out[f"A:{b}:{k}"] = R10.esc(sites, s["src"], s["secs"], fb | s["b2_base"] | s[f"scan_{k}"],
                                        fm_lo | s["b2_low"])[0]
    return out


def lab_steps_fold(model, F):
    import zero_day_r3_table as R3
    R5 = R12._r5()
    d = R5.setup("lab21", half="train")
    X, _ = R8._X("lab21", F)
    p = model.predict_proba(X)[:, 1]
    del X
    b2b, b2l = R12._beacon(R5, d)
    sc, _, op = d["S"]["v11m"]
    s = {"sites": np.asarray(d["sites"]).astype(str), "cal": np.asarray(d["cal"], bool), "normals": ["lab21"],
         "src": np.asarray(d["src"]).astype(str), "secs": np.asarray(d["secs"], float), "b2_base": b2b, "b2_low": b2l,
         "vm_sc": np.asarray(sc, float), "vm_op": np.array(op), **{f"scan_{k}": v for k, v in _scan_d(d).items()}}
    return {v: R3.lab_steps(d, a) for v, a in variants(p, s).items()}


def n12_diagnostic(order, chosen):
    """CTU-Normal-12 only: FM trained without the R11 set, then with Normal-12's first half; FPR on its second half."""
    s = R12._load("ctu_r11")
    m12 = s["sites"] == N12[1]
    t = s["secs"]
    mid = float(np.median(t[m12]))
    first, second = m12 & (t <= mid), m12 & (t > mid) & s["test"]
    rng = np.random.default_rng(R8.SEED + 13)
    base = R12.groups_lazy([n for n in order if n != "ctu_r11"])
    res = {"normal_12_flows": int(m12.sum()), "second_half_test_flows": int(second.sum())}
    for tag, extra in (("without_normal_12", []),
                       ("with_first_half", [("n12_first_half", s["X"][rng.choice(np.flatnonzero(first),
                                                                                   min(R8.CAP, int(first.sum())),
                                                                                   replace=False)], 0)])):
        model = R8.train(base + extra)
        al = variants(model.predict_proba(s["X"])[:, 1], s)
        res[tag] = {v: rate((a & second).sum(), second.sum()) for v, a in al.items() if v in ("E2", chosen)}
        del model
    return res


def design():
    F = [str(x) for x in R12._load(SETS[0])["feats"]]
    folds = {n: [n] for n in SETS}
    folds["owner"] = list(OWNER)
    order = NAMES + ["extra"]
    for f, held in folds.items():
        model = R8.train(R12.groups_lazy([n for n in order if n not in held]))
        for n in held:
            s = R12._load(n)
            np.save(CACHE / f"fold_p_{n}.npy", model.predict_proba(s["X"])[:, 1].astype(np.float64))
            del s
        if f == "owner":
            with open(CACHE / "owner_fold_fm.pkl", "wb") as fh:
                pickle.dump(model, fh)
        print("fold", f, "done", flush=True)
        del model
    per = {}
    for n in NAMES:
        s = R12._load(n)
        per.update(R12._rows(s, n, variants(np.load(CACHE / f"fold_p_{n}.npy"), s)))
        del s
    with open(CACHE / "owner_fold_fm.pkl", "rb") as fh:
        lab = lab_steps_fold(pickle.load(fh), F)
    res = {"prereg": "ZERO_DAY_R13_PREREG.md", "folds": folds, "E2": {**R12._summ(per, "E2"), "lab_steps": lab["E2"]},
           "arm": {}}
    for b in B_GRID:
        for k in K_GRID:
            v = f"A:{b}:{k}"
            res["arm"][v] = {"allowed": R12._allowed(per, v) and len(lab[v]) == 5, "fpr_rule": R12._allowed(per, v),
                             "lab_steps": lab[v], **R12._summ(per, v),
                             "per_benign_site": {key: x[v]["pct"] for key, x in per.items() if x["kind"] == "benign"}}
    ok = [v for v, g in res["arm"].items() if g["allowed"]]
    chosen = max(ok, key=lambda v: (res["arm"][v]["malware"]["pct"], -res["arm"][v]["benign_fpr"]["pct"],
                                    int(v.split(":")[2]))) if ok else None
    res["chosen"] = chosen
    res["per_site"] = per
    for v, g in res["arm"].items():
        print(v, "allowed", g["allowed"], "fpr_rule", g["fpr_rule"], "mal", g["malware"]["pct"], g["malware_boot95"],
              "mean", g["capture_mean"], "fpr", g["benign_fpr"]["pct"], "worst", g["worst_site"], "lab", g["lab_steps"],
              flush=True)
    print("E2", res["E2"]["malware"]["pct"], res["E2"]["benign_fpr"]["pct"], res["E2"]["lab_steps"], "chosen", chosen,
          flush=True)
    if chosen is not None:
        res["normal_12_diagnostic"] = n12_diagnostic(order, chosen)
        print("N12 diagnostic", res["normal_12_diagnostic"], flush=True)
        model = R8.train(R12.groups_lazy(order))
        pth = CACHE / "final_fm.pkl"
        with open(pth, "wb") as fh:
            pickle.dump(model, fh)
        res["final_model_sha256"] = hashlib.sha256(pth.read_bytes()).hexdigest()
        res["features"] = F
    (HERE / "zero_day_r13_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def _test_alerts(model, F, n, b, k, thr_own=None):
    R5 = R12._r5()
    d = R5.setup(n)
    X, _ = R8._X(n, F)
    assert len(X) == len(d["df"])
    p = model.predict_proba(X)[:, 1]
    del X
    b2b, b2l = R12._beacon(R5, d)
    sites, cal = np.asarray(d["sites"]).astype(str), np.asarray(d["cal"], bool)
    src, secs = np.asarray(d["src"]).astype(str), np.asarray(d["secs"], float)
    if thr_own is not None:
        fb, flo = p >= thr_own[0], p >= thr_own[1]
    else:
        fb, flo = (R10.fm_flags(p, sites, cal, d["normals"], x) for x in (b, LOW))
    sc = _scan_d(d)[k]
    return d, {"E2 (live rule)": R5.run(d, "E2"), "R13 arm": R10.esc(sites, src, secs, fb | b2b | sc, flo | b2l),
               "R13 SCAN only": (sc, set())}


def test():
    import zero_day_r3_table as R3
    import zero_day_r7_table as R7
    import zero_day_r11_table as R11
    dz = json.loads((HERE / "zero_day_r13_design.json").read_text(encoding="utf-8"))
    assert dz["chosen"] is not None, "R13 failed at design: the test set stays unscored"
    _, b, k = dz["chosen"].split(":")
    b, k = float(b), int(k)
    pth = CACHE / "final_fm.pkl"
    assert hashlib.sha256(pth.read_bytes()).hexdigest() == dz["final_model_sha256"], "final FM changed"
    with open(pth, "rb") as fh:
        model = pickle.load(fh)
    F = dz["features"]
    po = {}
    for n in OWNER:
        s = R12._load(n)
        po[n] = model.predict_proba(s["X"][s["cal"]])[:, 1]
        del s
    thr_own = tuple(max(R8._thr(po[n], x) for n in OWNER) for x in (b, LOW))
    res = {"prereg": "ZERO_DAY_R13_PREREG.md", "chosen": dz["chosen"], "owner_fm_thresholds": thr_own, "results": {}}
    runs = {TEST: _test_alerts(model, F, TEST, b, k)}
    for n in OWNER:
        runs[n] = _test_alerts(model, F, n, b, k, thr_own)
    ct = runs[TEST][0]
    res["labelled"] = {s: {"attack": int((ct["att"] & (ct["sites"] == s)).sum()),
                           "benign": int((ct["df"]["benign"].to_numpy() & (ct["sites"] == s)).sum())} for s in Z.R13}
    for v in runs[TEST][1]:
        row = {}
        for n, (d, al) in runs.items():
            a, hosts = al[v]
            row[n] = R3.benign_cost(d, a, hosts)
            R7._add_cis(row[n], d, a)
            if n == TEST:
                row[n].update(R3.bot_metrics(d, a))
                k_, n_ = (int(x) for x in row[n]["infected_hosts_caught"].split("/"))
                row[n]["infected_hosts_caught_wilson95"] = wilson(k_, n_)
                row[n]["per_normal_fpr"] = {s: rate((a & d["test"] & (d["sites"] == s)).sum(),
                                                    (d["test"] & (d["sites"] == s)).sum()) for s in d["normals"]}
            if n == "lab21":
                row[n]["lab_steps"] = R3.lab_steps(d, a)
        l_, h_ = row["lab21"]["benign_flow_fpr"], row["home23"]["benign_flow_fpr"]
        row["owner_pooled_fpr"] = rate(l_["k"] + h_["k"], l_["n"] + h_["n"])
        cc = row[TEST]
        rec = [cc["recall_" + x]["pct"] for x in ct["bots"]]
        row["capture_mean_recall"] = round(float(np.mean(rec)), 3)
        row["capture_mean_boot95"] = R11._boot_mean(rec)
        nets = [x["pct"] for x in cc["per_normal_fpr"].values()] + [l_["pct"], h_["pct"]]
        row["every_network_below_5"] = bool(all(x is not None and x < 5 for x in nets))
        row["finish_line"] = bool(cc["botnet_flow_recall"]["pct"] > 95 and row["every_network_below_5"]
                                  and row["owner_pooled_fpr"]["pct"] < 5 and len(row["lab21"]["lab_steps"]) == 5)
        res["results"][v] = row
        print(v, cc["botnet_flow_recall"]["pct"], row["capture_mean_recall"], cc["per_normal_fpr"],
              row["owner_pooled_fpr"]["pct"], row["lab21"]["lab_steps"], flush=True)
    (HERE / "zero_day_r13_table.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    bots = list(ct["bots"])
    lines = ["| Variant | Malware flows (capture bootstrap 95%) | Mean over captures (95%) | per capture (" +
             " / ".join(x.split("_")[2] for x in bots) + ") | Infected hosts | Normal FPR per network (" +
             " / ".join(ct["normals"]) + ") | Owner FPR (lab / home) | Lab steps | Every network < 5% | Finish line |",
             "|" + "---|" * 10]
    for v, r in res["results"].items():
        cc = r[TEST]
        bb = cc.get("botnet_recall_capture_bootstrap") or {}
        lines.append(f"| {v} | {pc(cc['botnet_flow_recall'])} ({bb.get('ci95')}) | {r['capture_mean_recall']}% "
                     f"({r['capture_mean_boot95']}) | {' / '.join(pc(cc['recall_' + x]) for x in bots)} | "
                     f"{cc['infected_hosts_caught']} | {' / '.join(pc(x) for x in cc['per_normal_fpr'].values())} | "
                     f"{pc(r['owner_pooled_fpr'])} ({pc(r['lab21']['benign_flow_fpr'])} / "
                     f"{pc(r['home23']['benign_flow_fpr'])}) | {', '.join(r['lab21']['lab_steps'])} | "
                     f"{r['every_network_below_5']} | {r['finish_line']} |")
    (HERE / "zero_day_r13_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def run_design():
    import traceback
    import zero_day_r6_gate as G
    import zero_day_r11_table as R11
    G.LOG, G.MIN_MB = HERE / "zero_day_r13.log", 700
    G.CORE |= R11.PERMANENT
    try:
        for n in NAMES:
            if not (CACHE / f"{n}.npz").exists():
                G.wait_ok(f"prep_{n}")
                prep(n)
                G.log(f"prep_{n}: done")
        G.wait_ok("design")
        G.log("design: start")
        design()
        G.log("ZERO_DAY_R13_DESIGN_DONE")
    except Exception:
        G.log("STOP: " + traceback.format_exc().replace("\n", " | ")[-1500:])


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "prep":
        for n in sys.argv[2:] or NAMES:
            prep(n)
    elif cmd == "design":
        design()
    elif cmd == "test":
        test()
    elif cmd == "run_design":
        run_design()
    elif cmd == "scan_selftest":
        t = np.arange(30, dtype=float)
        f = scan_flags(np.array(["a"] * 30 + ["b"] * 30), np.array(["v"] * 60), np.r_[np.arange(30), np.full(30, 443)],
                       np.r_[t, t], ks=[10, 20, 50])
        print({k: int(v.sum()) for k, v in f.items()})  # expect 10->30 (a only), 20->30, 50->0
    else:
        raise SystemExit("usage: prep [SET...] | design | test | run_design | scan_selftest")
