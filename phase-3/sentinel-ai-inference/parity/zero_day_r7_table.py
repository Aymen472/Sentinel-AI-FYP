"""Zero-day round 7: per-host self-baseline (new idea class; see ZERO_DAY_ROUNDS.md, R7).

R6 showed that a model trained across networks calls every unseen benign network "malicious". R7 compares each host
ONLY with its own earlier behaviour: the host's first L active 15-minute windows (host_window.py features) are its
baseline; every later window gets a deviation score = the largest robust z over the 20 features,
z_f = |x_f - median_f| / max(1.4826 * MAD_f, floor_f). floor_f = 10% of the feature's standard deviation over all
SEEN benign windows (fixed in design, stored in zero_day_r7_design.json). No model is trained.
Flow alert (variant "E2+SB") = E2 (live combo rule) OR the flow's local host has a deviation score at or above the
SB threshold in the flow's bin. Windows inside the learning period never alert (SB). SB alerts arrive at bin end.

  python zero_day_r7_table.py design -> SEEN data only (R6 caches); grid L x budget; writes zero_day_r7_design.json
  python zero_day_r7_table.py test   -> ctu_r6 + owner lab21 / home23 TEST halves; writes zero_day_r7_table.json/.md
Known limit: most malware captures start infected, so the learning windows already contain malware; SB then only sees
changes inside the infection. Owner captures are short (lab <= 10 windows per host, home <= 3), so SB rarely gets past
the learning period there.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import host_window as H  # noqa: E402
import zero_day_r6_table as R6  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate  # noqa: E402

LS = [4, 8, 16]
BUDGETS = [0.002, 0.005, 0.01, 0.02]


def sb_scores(W: pd.DataFrame, L: int, floor: np.ndarray) -> pd.Series:
    """Deviation score per window (NaN inside the learning period). W: windows of ONE group, index (host, bin)."""
    w = W.reset_index()
    out = np.full(len(w), np.nan)
    X = np.nan_to_num(w[H.FEATURES].to_numpy(dtype=float))
    for _, idx in w.groupby("host", sort=False).indices.items():
        idx = idx[np.argsort(w["bin"].to_numpy()[idx], kind="stable")]
        if len(idx) <= L:
            continue
        base = X[idx[:L]]
        med = np.median(base, axis=0)
        scale = np.maximum(1.4826 * np.median(np.abs(base - med), axis=0), floor)
        out[idx[L:]] = (np.abs(X[idx[L:]] - med) / scale).max(axis=1)
    return pd.Series(out, index=W.index)


def _groups(sets, with_test=False):
    """Yields (group, windows, rows, flow dict, flow mask, metric kind). Owner sets: TRAIN half flows in design,
    TEST half flows in test; history is always the whole capture in time order (causal)."""
    for name, s in sets.items():
        W = s["windows"]
        if name in R6.CTU_SETS + ("ctu_r6",):
            fl = s["flows"]["main"]
            for key in W["group"].unique():
                k = key.split(":")[1]
                if k in R6.EXCLUDE:
                    continue
                yield key, W[W["group"] == key], s["rows"][s["rows"]["key"] == k], fl, fl["sites"] == k
        elif name in ("lab21", "home23"):
            fl = s["flows"]["test" if with_test else "train"]
            yield name, W, s["rows"], fl, np.ones(len(fl["att"]), bool)


def _scored(sets, L, floor, with_test=False):
    out = []
    for g, W, rows, fl, fmask in _groups(sets, with_test):
        sc = sb_scores(W, L, floor)
        out.append((g, W, sc, rows, fl, fmask))
    return out


def sb_thr(scored, budget):
    """Highest threshold so that at most `budget` of SEEN benign flows (each benign group weighted equally) fall in
    alerted windows."""
    s_all, w_all = [], []
    for g, W, sc, *_ in scored:
        m = (W["label"] == 0).to_numpy() & sc.notna().to_numpy()
        tot = W.loc[W["label"] == 0, "n"].sum()
        if not m.any() or tot == 0:
            continue
        s_all.append(sc.to_numpy()[m])
        w_all.append(W["n"].to_numpy(dtype=float)[m] / tot)
    s, wt = np.concatenate(s_all), np.concatenate(w_all)
    o = np.argsort(-s)
    cum = np.cumsum(wt[o]) / len(w_all)
    ok = np.flatnonzero(cum <= budget)
    return float(np.nextafter(s[o][ok[-1]], np.inf)) if len(ok) else float(np.nextafter(s.max(), np.inf))


def _flow_alert(sc, rows, nf, thr):
    return np.nan_to_num(H.flow_windows(rows, nf, sc), nan=-1.0) >= thr


def design():
    sets = {n: R6.load_cache(n) for n in R6.DESIGN_SETS}
    Wb = pd.concat([s["windows"] for s in sets.values()])
    Wb = Wb[(Wb["label"] == 0) & ~(Wb["set"].isin(["lab21", "home23"]) & (Wb["half"] != "train"))]
    floor = 0.1 * Wb[H.FEATURES].std().fillna(0).to_numpy(dtype=float) + 1e-9
    flow_sets = {n: v for n, v in sets.items() if n != "cicids_monday" and n != "cse18"}  # no flow-level E2 cache
    res = {"design_sets": sorted(flow_sets), "excluded": sorted(R6.EXCLUDE), "floor": dict(zip(H.FEATURES,
           floor.tolist())), "grid": {}, "threshold_sets": sorted(sets)}
    for L in LS:
        # threshold data: every SEEN benign window (CTU normals, owner TRAIN halves, CICIDS Monday, CSE-2018 hosts)
        thr_scored = _scored({n: (_train_only(v) if n in ("lab21", "home23") else v) for n, v in sets.items()},
                             L, floor) + [(n, sets[n]["windows"], sb_scores(sets[n]["windows"], L, floor), None, None,
                                           None) for n in ("cicids_monday", "cse18")]
        scored = _scored(flow_sets, L, floor)
        for b in BUDGETS:
            thr = sb_thr(thr_scored, b)
            per, ak, an, ek, bk, bn, ebk = {}, 0, 0, 0, 0, 0, 0
            for g, W, sc, rows, fl, fmask in scored:
                sb = _flow_alert(sc, rows, len(fl["att"]), thr) & fmask
                al = fl["e2"] | sb
                att, ben = fl["att"] & fmask, fl["test"] & fmask
                per[g] = {"malware": rate((al & att).sum(), att.sum()) if att.any() else None,
                          "e2_malware": rate((fl["e2"] & att).sum(), att.sum()) if att.any() else None,
                          "fpr": rate((al & ben).sum(), ben.sum()) if ben.any() else None,
                          "e2_fpr": rate((fl["e2"] & ben).sum(), ben.sum()) if ben.any() else None,
                          "scored_windows_share": round(float(sc.notna().mean()), 4)}
                ak += int((al & att).sum()); an += int(att.sum()); ek += int((fl["e2"] & att).sum())
                bk += int((al & ben).sum()); bn += int(ben.sum()); ebk += int((fl["e2"] & ben).sum())
            ok = all(v["fpr"]["pct"] < 5 for v in per.values() if v["fpr"] is not None)
            # amendment 2026-12-28 (after the first design run, before any R7 test capture was converted): a site
            # where E2 alone is already >= 5% (CTU-Normal-21: 5.003%) passes if SB adds no false alarm there
            ok_am = all(v["fpr"]["pct"] < 5 or v["fpr"]["pct"] <= v["e2_fpr"]["pct"]
                        for v in per.values() if v["fpr"] is not None)
            k = f"L={L} B={b}"
            res["grid"][k] = {"L": L, "budget": b, "thr": thr, "per_group": per, "all_benign_under_5": ok, "allowed_amended": ok_am,
                              "malware_E2+SB": rate(ak, an), "malware_E2": rate(ek, an), "fpr_E2+SB": rate(bk, bn),
                              "fpr_E2": rate(ebk, bn)}
            g = res["grid"][k]
            print(k, "thr", round(thr, 2), "mal", g["malware_E2+SB"]["pct"], "(E2", g["malware_E2"]["pct"], ") fpr",
                  g["fpr_E2+SB"]["pct"], "ok", ok, "worst", max((v["fpr"]["pct"], gg) for gg, v in per.items()
                                                                 if v["fpr"] is not None), flush=True)
    res["rule"] = "amended 2026-12-28: every seen benign site < 5% flow FPR, or not above E2 alone where E2 >= 5%"
    ok = [k for k, g in res["grid"].items() if g["allowed_amended"]]
    res["chosen"] = max(ok, key=lambda k: (res["grid"][k]["malware_E2+SB"]["pct"], -res["grid"][k]["fpr_E2+SB"]["pct"])) \
        if ok else None
    c = res["chosen"]
    res["design_gain_over_E2"] = bool(c is not None and res["grid"][c]["malware_E2+SB"]["pct"]
                                      > res["grid"][c]["malware_E2"]["pct"] + 1.0)
    print("chosen", c, "gain", res["design_gain_over_E2"])
    (HERE / "zero_day_r7_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def _train_only(s):
    """Owner set for the threshold: windows labelled benign only where they lie in the TRAIN half."""
    s = dict(s)
    W = s["windows"].copy()
    W.loc[W["half"] != "train", "label"] = -1
    s["windows"] = W
    return s


def test():
    dz = json.loads((HERE / "zero_day_r7_design.json").read_text(encoding="utf-8"))
    c = dz["chosen"]
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R7", "chosen": c, "design_gain_over_E2": dz["design_gain_over_E2"],
           "results": {}}
    hwd = {}
    if c is not None:
        L, thr = dz["grid"][c]["L"], dz["grid"][c]["thr"]
        floor = np.array([dz["floor"][f] for f in H.FEATURES])
        sets = {n: R6.load_cache(n) for n in ("ctu_r6", "lab21", "home23")}
        for g, W, sc, rows, fl, fmask in _scored(sets, L, floor, with_test=True):
            name = g.split(":")[0]
            sb = _flow_alert(sc, rows, len(fl["att"]), thr) & fmask
            hwd[name] = hwd.get(name, np.zeros(len(fl["att"]), bool)) | sb
            res.setdefault("scored_windows_share", {})[g] = round(float(sc.notna().mean()), 4)
        del sets
    import zero_day_r3_table as R3
    import zero_day_r5_table as R5
    R5.evidence = lambda d, name: {}
    sets = {n: R5.setup(n) for n in ("ctu_r6", "lab21", "home23")}
    res["labelled"] = {k: {"attack": int((sets["ctu_r6"]["att"] & (sets["ctu_r6"]["sites"] == k)).sum()),
                           "benign": int((sets["ctu_r6"]["df"]["benign"].to_numpy()
                                          & (sets["ctu_r6"]["sites"] == k)).sum())} for k in Z.R6}
    for tag in ["no escalation", "E2 (live rule)"] + (["E2+SB"] if c is not None else []):
        row = {}
        for n, d in sets.items():
            al, hosts = R5.run(d, "none" if tag == "no escalation" else "E2")
            sb_only = np.zeros(len(al), bool)
            if tag == "E2+SB":
                sb = hwd[n]
                assert len(sb) == len(al)
                sb_only = sb & ~al
                al = al | sb
                hosts = set(hosts) | {(s, x) for s, x in zip(d["sites"][sb], d["src"][sb])}
            row[n] = R3.benign_cost(d, al, hosts)
            if n == "ctu_r6":
                row[n].update(R3.bot_metrics(d, al))
                row[n]["live_minutes_to_first_alert"] = R6._live_minutes(d, al, sb_only)
                row[n]["sb_only_alert_flows"] = int(sb_only.sum())
            if n == "lab21":
                row[n]["lab_steps"] = R3.lab_steps(d, al)
        l, h = row["lab21"]["benign_flow_fpr"], row["home23"]["benign_flow_fpr"]
        row["owner_pooled_fpr"] = rate(l["k"] + h["k"], l["n"] + h["n"])
        cc = row["ctu_r6"]
        row["finish_line_flow_level"] = bool(cc["botnet_flow_recall"]["pct"] > 95 and cc["benign_flow_fpr"]["pct"] < 5
                                             and row["owner_pooled_fpr"]["pct"] < 5 and len(row["lab21"]["lab_steps"]) == 5)
        res["results"][tag] = row
        print(tag, cc["botnet_flow_recall"]["pct"], cc["benign_flow_fpr"]["pct"], row["owner_pooled_fpr"]["pct"],
              row["lab21"]["lab_steps"], flush=True)
    (HERE / "zero_day_r7_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    bots = sets["ctu_r6"]["bots"]
    lines = ["| Variant | Malware flows caught | per capture (" + " / ".join(x.split("_")[1] for x in bots) + ") | "
             "Infected hosts | Minutes to first alert (live) | Normal FPR | Normal hosts escalated | Owner FPR | "
             "Lab hosts escalated | Lab steps |", "|" + "---|" * 10]
    for k, r in res["results"].items():
        cc = r["ctu_r6"]
        mins = list(cc["live_minutes_to_first_alert"].values())
        lines.append(f"| {k} | {pc(cc['botnet_flow_recall'])} | {' / '.join(pc(cc['recall_' + x]) for x in bots)} | "
                     f"{cc['infected_hosts_caught']} | {', '.join('-' if v is None else str(v) for v in mins)} | "
                     f"{pc(cc['benign_flow_fpr'])} | {cc['benign_hosts_escalated']}/{cc['benign_hosts']} | "
                     f"{pc(r['owner_pooled_fpr'])} | {r['lab21']['benign_hosts_escalated']}/{r['lab21']['benign_hosts']} | "
                     f"{', '.join(r['lab21']['lab_steps'])} |")
    (HERE / "zero_day_r7_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    {"design": design, "test": test}[sys.argv[1]]()
