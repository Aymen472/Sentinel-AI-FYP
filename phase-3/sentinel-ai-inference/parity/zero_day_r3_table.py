"""Zero-day round 3: host-level escalation (pre-registered in ZERO_DAY_ROUNDS.md, section R3).

  python zero_day_r3_table.py design   -> chooses (k, min alert share) per base on SEEN data only (ctu_r2b normals, CICIDS Friday benign
                                          hosts); writes zero_day_r3_design.json. Never reads ctu_r3.
  python zero_day_r3_table.py test     -> final R3 numbers with the chosen k (ctu_r3, owner lab21 / home23 held-out
                                          halves); writes zero_day_r3_table.json / .md
All bases use per-site calibration (R2b method): own budget for the base threshold, 20% budget for the low threshold.
Host = Src IP. Benign (clean) host = a source host that is in no attack-labelled flow (as source or destination).
Two false-alarm rates: all benign-labelled flows ("benign_flow_fpr") and benign flows of clean hosts only
("clean_host_flow_fpr"; benign-labelled flows of an infected or attacked host are left out). k is chosen on the second.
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
import host_escalation as E  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import BUDGET, CAL_FRAC, alert, rate, scores, site_thr  # noqa: E402

LOW_BUDGET = 0.20
KS = [2, 3, 5, 10, 20]
FRACS = [0.0, 0.2, 0.3, 0.5]  # rule E2 (added after E alone failed on design data): minimum alert share
BASES = {"v11m+beacon2": ["v11m", "beacon2"], "v11u+beacon2": ["v11u", "beacon2"], "v11j": ["v11j"]}
PRIMARY = "v11m+beacon2"
COLS = ["Src IP", "Dst IP", "Timestamp", "Label"]


def setup(name):
    df = Z.load(name, usecols=lambda c: c.strip() in COLS)
    att, ben = df["attack"].to_numpy(), df["benign"].to_numpy()
    t = df["_t"]
    if name in ("ctu_r2b", "ctu_r3", "ctu_r4", "ctu_r5"):
        spec = {"ctu_r2b": Z.R2B, "ctu_r3": Z.R3, "ctu_r4": getattr(Z, "R4", None), "ctu_r5": getattr(Z, "R5", None)}[name]
        sites = df["_file"].to_numpy()
        normals = [k for k, v in spec.items() if v[1] == "benign"]
        bots = [k for k, v in spec.items() if v[1] == "attack"]
        pool = ben
    else:
        sites = np.full(len(df), name, dtype=object)
        normals, bots = [name], []
        pool = ben & (df["half"].eq("test").to_numpy() if name in ("lab21", "home23") else True)
    cal = np.zeros(len(df), bool)
    test = np.zeros(len(df), bool)
    for k in normals:
        m = sites == k
        tm = t[m & pool]
        cut = tm.min() + (tm.max() - tm.min()) * CAL_FRAC
        cal |= m & pool & (t <= cut).to_numpy()
        test |= m & pool & (t > cut).to_numpy()
    src, dst = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
    bad = set(src[att]) | set(dst[att])
    secs = (t.astype("int64") / 1e9).where(t.notna(), np.nan).to_numpy(dtype="float64")
    return {"name": name, "df": df, "sites": sites, "normals": normals, "bots": bots, "cal": cal, "test": test,
            "att": att, "src": src, "dst": dst, "secs": secs, "bad_hosts": bad, "S": scores(name, len(df))}


def alerts(d, parts, cfg):
    """Base and escalated alerts for one set (per-site thresholds; bots at the median of the normal thresholds)."""
    n = len(d["df"])
    base, low = np.zeros(n, bool), np.zeros(n, bool)
    for p in parts:
        sc, _, op = d["S"][p]
        for budget, out in ((BUDGET[p], base), (LOW_BUDGET, low)):
            ths = {}
            for s in d["normals"]:
                m = d["sites"] == s
                ths[s] = site_thr(sc, d["cal"] & m, budget, op)
                out[m] |= alert(sc[m], ths[s], op)
            med = float(np.median(list(ths.values())))
            for s in d["bots"]:
                m = d["sites"] == s
                out[m] |= alert(sc[m], med, op)
    if cfg is None:
        return base, set()
    k, frac = cfg
    esc = base.copy()
    hosts = set()
    for s in np.unique(d["sites"]):
        m = np.flatnonzero(d["sites"] == s)
        a, h = E.escalate(d["src"][m], d["secs"][m], base[m], low[m], k, min_frac=frac)
        esc[m] = a
        hosts |= {(s, x) for x in h}
    return esc, hosts


def benign_cost(d, al, hosts):
    test = d["test"]
    bh = sorted({(s, x) for s, x in zip(d["sites"][test], d["src"][test]) if x not in d["bad_hosts"]})
    esc = [h for h in bh if h in hosts]
    clean = test & np.array([x not in d["bad_hosts"] for x in d["src"]])
    return {"benign_flow_fpr": rate((al & test).sum(), test.sum()),
            "clean_host_flow_fpr": rate((al & clean).sum(), clean.sum()),
            "benign_hosts": len(bh), "benign_hosts_escalated": len(esc),
            "benign_hosts_escalated_pct": round(100 * len(esc) / len(bh), 2) if bh else None}


def bot_metrics(d, al):
    out = {"botnet_flow_recall": rate((al & d["att"]).sum(), d["att"].sum()), "hosts": {}}
    spec = {"ctu_r2b": Z.R2B, "ctu_r3": Z.R3, "ctu_r4": getattr(Z, "R4", None), "ctu_r5": getattr(Z, "R5", None)}[d["name"]]
    for s in d["bots"]:
        m = d["sites"] == s
        out[f"recall_{s}"] = rate((al & d["att"] & m).sum(), (d["att"] & m).sum())
        for h in spec[s][0].split(","):
            hm = m & ((d["src"] == h) | (d["dst"] == h)) & d["att"]
            if not hm.any():
                out["hosts"][f"{s}:{h}"] = {"flows": 0}
                continue
            first = np.nanmin(d["secs"][hm])
            fa = d["secs"][hm & al]
            out["hosts"][f"{s}:{h}"] = {"flows": int(hm.sum()), "caught": bool(len(fa)),
                                        "minutes_to_first_alert": round((np.nanmin(fa) - first) / 60, 1) if len(fa) else None}
    hs = out["hosts"].values()
    out["infected_hosts_caught"] = f"{sum(1 for h in hs if h.get('caught'))}/{sum(1 for h in hs if h.get('flows'))}"
    return out


def lab_steps(d, al):
    a, v, ws = Z.lab21_windows()
    df = d["df"]
    pair, t = df["attack"].to_numpy(), df["_t"]
    caught = set()
    for w in ws:
        if w["attack"]:
            inw = ((t >= pd.Timestamp(w["start_utc"])) & (t <= pd.Timestamp(w["end_utc"]))).to_numpy()
            if (inw & pair & al).any():
                caught.add(w["name"].split()[0])
    return sorted(caught)


def design():
    sets = [setup("ctu_r2b"), setup("cicids_friday")]
    res = {"design_sets": ["ctu_r2b (seen)", "cicids_friday benign hosts (seen)"], "low_budget": LOW_BUDGET, "bases": {}}
    for b, parts in BASES.items():
        rows = {}
        for k in [None] + [(k, f) for f in FRACS for k in KS]:
            r = {}
            tk = tn = hk = hn = 0
            for d in sets:
                al, hosts = alerts(d, parts, k)
                c = benign_cost(d, al, hosts)
                r[d["name"]] = c
                tk += c["clean_host_flow_fpr"]["k"]; tn += c["clean_host_flow_fpr"]["n"]
                hk += c["benign_hosts_escalated"]; hn += c["benign_hosts"]
                if d["bots"]:
                    r[d["name"]]["bots"] = bot_metrics(d, al)
            r["pooled_clean_host_flow_fpr"] = rate(tk, tn)  # selection criterion (benign flows of clean hosts)
            r["pooled_benign_hosts_escalated_pct"] = round(100 * hk / hn, 2) if hn else None
            rows["none" if k is None else f"k={k[0]},frac={k[1]}"] = r
        ok = [(k, f) for f in FRACS for k in KS
              if rows[f"k={k},frac={f}"]["pooled_benign_hosts_escalated_pct"] <= 5
              and rows[f"k={k},frac={f}"]["pooled_clean_host_flow_fpr"]["pct"] < 5]
        best = max(ok, key=lambda c: (rows[f"k={c[0]},frac={c[1]}"]["ctu_r2b"]["bots"]["botnet_flow_recall"]["pct"],
                                      -c[0], -c[1])) if ok else None
        res["bases"][b] = {"rows": rows, "chosen_k": list(best) if best else None}
        print(b, "chosen k", res["bases"][b]["chosen_k"], flush=True)
    (HERE / "zero_day_r3_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def test():
    dz = json.loads((HERE / "zero_day_r3_design.json").read_text(encoding="utf-8"))
    sets = {n: setup(n) for n in ("ctu_r3", "lab21", "home23")}
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R3", "chosen_k": {b: dz["bases"][b]["chosen_k"] for b in BASES},
           "labelled": {k: {"attack": int((sets["ctu_r3"]["att"] & (sets["ctu_r3"]["sites"] == k)).sum()),
                            "benign": int((sets["ctu_r3"]["df"]["benign"].to_numpy() & (sets["ctu_r3"]["sites"] == k)).sum())}
                        for k in Z.R3}, "results": {}}
    for b, parts in BASES.items():
        ck = tuple(res["chosen_k"][b]) if res["chosen_k"][b] else None
        for tag, k in (("no escalation", None), (f"escalation k,frac={ck}", ck)):
            if tag.startswith("escalation") and k is None:
                continue
            row = {}
            for n, d in sets.items():
                al, hosts = alerts(d, parts, k)
                row[n] = benign_cost(d, al, hosts)
                if n == "ctu_r3":
                    row[n].update(bot_metrics(d, al))
                if n == "lab21":
                    row[n]["lab_steps"] = lab_steps(d, al)
            ok_ = (sets and row["ctu_r3"]["botnet_flow_recall"]["pct"] > 95 and row["ctu_r3"]["benign_flow_fpr"]["pct"] < 5)
            row["finish_line_flow_level"] = bool(ok_)
            res["results"][f"{b} [{tag}]"] = row
    (HERE / "zero_day_r3_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    lines = ["| Candidate | Bot flows caught | per bot (s2/s3/s12/s13) | Infected hosts | Minutes to first alert | "
             "Normal FPR | Normal hosts escalated | Lab FPR / hosts esc. | Home FPR / hosts esc. | Lab steps |",
             "|" + "---|" * 10]
    for k, r in res["results"].items():
        c = r["ctu_r3"]
        mins = [h.get("minutes_to_first_alert") for h in c["hosts"].values() if h.get("flows")]
        lines.append(
            f"| {k} | {pc(c['botnet_flow_recall'])} | {' / '.join(pc(c['recall_' + s]) for s in sets['ctu_r3']['bots'])} | "
            f"{c['infected_hosts_caught']} | {', '.join('-' if m is None else str(m) for m in mins)} | "
            f"{pc(c['benign_flow_fpr'])} | {c['benign_hosts_escalated']}/{c['benign_hosts']} | "
            f"{pc(r['lab21']['benign_flow_fpr'])} / {r['lab21']['benign_hosts_escalated']}/{r['lab21']['benign_hosts']} | "
            f"{pc(r['home23']['benign_flow_fpr'])} / {r['home23']['benign_hosts_escalated']}/{r['home23']['benign_hosts']} | "
            f"{', '.join(r['lab21']['lab_steps'])} |")
    (HERE / "zero_day_r3_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    {"design": design, "test": test}[sys.argv[1]]()
