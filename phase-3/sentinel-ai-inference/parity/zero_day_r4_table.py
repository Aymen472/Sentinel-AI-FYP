"""Zero-day round 4: DNS host evidence added to host escalation (pre-registered in ZERO_DAY_ROUNDS.md, section R4).

  python zero_day_r4_table.py design  -> fits DNS-evidence thresholds on benign SEEN data, chooses (percentile, k_alt)
                                         on seen data; writes zero_day_r4_design.json. Never reads ctu_r4.
  python zero_day_r4_table.py test    -> final R4 numbers (ctu_r4 + owner lab21 / home23 held-out halves);
                                         writes zero_day_r4_table.json / .md
Base: v11m + beacon v2, per-site calibration (R2b), with R3 escalation E2 (k=20, share 0.3) kept unchanged.
E3 = E2 OR (a base alert on a flow whose host is "DNS-suspect" at that time AND >= k_alt base alerts in 30 min).
DNS-suspect: unresolved_share, nx_share or n_domains above its benign percentile (fitted on clean hosts of the
design benign data: CTU-Normal 20/24/26/23/28 and the owner's TRAIN halves).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import dns_host_evidence as D  # noqa: E402
import host_escalation as E  # noqa: E402
import zero_day_r3_table as R3  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import BUDGET, CAL_FRAC, alert, rate, site_thr  # noqa: E402

R3.COLS = R3.COLS + ["Dst Port"]
DATA = Z.HERE.parents[2] / "phase-2" / "sentinel-ai-ml" / "data"
OWNER_PCAP = {"lab21": Path("D:/lab_20261221/lab_eth.pcapng"), "home23": Path("D:/live_20261223/live_eth.pcapng")}
DNS_CACHE = HERE / "_dns_cache"
DNS_CACHE.mkdir(exist_ok=True)
PARTS = ["v11m", "beacon2"]
E2 = (20, 0.3)
PCTS = [99.0, 99.9]
KALT = [1, 2, 3, 5]
FEATS = ["unresolved_share", "nx_share", "n_domains"]


def setup(name, half="test"):
    d = R3.setup(name)
    if name in ("lab21", "home23") and half == "train":
        df, t = d["df"], d["df"]["_t"]
        pool = df["benign"].to_numpy() & df["half"].eq("train").to_numpy()
        tm = t[pool]
        cut = tm.min() + (tm.max() - tm.min()) * CAL_FRAC
        d["cal"] = pool & (t <= cut).to_numpy()
        d["test"] = pool & (t > cut).to_numpy()
        d["name"] = f"{name}_train"
    d["ev"] = evidence(d, name)
    return d


def evidence(d, name):
    ev = np.zeros((len(d["df"]), len(FEATS)))
    dport = d["df"]["Dst Port"].to_numpy()
    for s in np.unique(d["sites"]):
        m = np.flatnonzero(d["sites"] == s)
        pcap = OWNER_PCAP[name] if name in OWNER_PCAP else DATA / Z.PCAP_DIRS[name] / f"{s}.pcap"
        dns = D.dns_records(pcap, DNS_CACHE / f"{name}__{s}.csv")
        e = D.evidence(d["src"][m], d["dst"][m], dport[m], d["secs"][m], dns)
        ev[m] = e[FEATS].to_numpy()
    return ev


def base_low(d):
    n = len(d["df"])
    base, low = np.zeros(n, bool), np.zeros(n, bool)
    for p in PARTS:
        sc, _, op = d["S"][p]
        for budget, out in ((BUDGET[p], base), (R3.LOW_BUDGET, low)):
            ths = {}
            for s in d["normals"]:
                m = d["sites"] == s
                ths[s] = site_thr(sc, d["cal"] & m, budget, op)
                out[m] |= alert(sc[m], ths[s], op)
            med = float(np.median(list(ths.values())))
            for s in d["bots"]:
                m = d["sites"] == s
                out[m] |= alert(sc[m], med, op)
    return base, low


def run(d, mode, thr=None, k_alt=None):
    base, low = base_low(d)
    if mode == "none":
        return base, set()
    alt = None
    if mode == "E3":
        alt = (d["ev"] > np.asarray(thr)[None, :]).any(axis=1)
    out = base.copy()
    hosts = set()
    for s in np.unique(d["sites"]):
        m = np.flatnonzero(d["sites"] == s)
        a, h = E.escalate(d["src"][m], d["secs"][m], base[m], low[m], E2[0], min_frac=E2[1],
                          alt=None if alt is None else alt[m], k_alt=k_alt)
        out[m] = a
        hosts |= {(s, x) for x in h}
    return out, hosts


def clean(d):
    return np.array([x not in d["bad_hosts"] for x in d["src"]])


def design():
    ben = [setup("ctu_r2b"), setup("ctu_r3"), setup("lab21", "train"), setup("home23", "train")]
    res = {"design_sets": [d["name"] for d in ben], "thresholds": {}, "grid": {}}
    pool = np.vstack([d["ev"][d["df"]["benign"].to_numpy() & clean(d)] for d in ben])
    for p in PCTS:
        res["thresholds"][str(p)] = [float(np.percentile(pool[:, j], p)) for j in range(len(FEATS))]
    cfgs = [("none", None, None), ("E2", None, None)] + [("E3", p, k) for p in PCTS for k in KALT]
    for mode, p, k in cfgs:
        key = mode if mode != "E3" else f"E3 p={p} k_alt={k}"
        tk = tn = hk = hn = ak = an = 0
        per = {}
        for d in ben:
            al, hosts = run(d, mode, res["thresholds"][str(p)] if p else None, k)
            c = R3.benign_cost(d, al, hosts)
            per[d["name"]] = c
            tk += c["clean_host_flow_fpr"]["k"]; tn += c["clean_host_flow_fpr"]["n"]
            hk += c["benign_hosts_escalated"]; hn += c["benign_hosts"]
            if d["bots"]:
                b = R3.bot_metrics(d, al)
                per[d["name"]]["bots"] = b
                ak += b["botnet_flow_recall"]["k"]; an += b["botnet_flow_recall"]["n"]
        res["grid"][key] = {"per_set": per, "clean_host_flow_fpr": rate(tk, tn),
                            "benign_hosts_escalated_pct": round(100 * hk / hn, 2) if hn else None,
                            "design_bot_recall": rate(ak, an)}
        g = res["grid"][key]
        print(key, g["design_bot_recall"]["pct"], g["clean_host_flow_fpr"]["pct"], g["benign_hosts_escalated_pct"],
              flush=True)
    # every design benign site must stay under 5% on its own (the pooled rate hid a 32% home-network rate at p=99)
    ok = [k for k, g in res["grid"].items() if k.startswith("E3") and g["benign_hosts_escalated_pct"] <= 5
          and g["clean_host_flow_fpr"]["pct"] < 5
          and all(c["clean_host_flow_fpr"]["pct"] < 5 for c in g["per_set"].values())]
    res["chosen"] = max(ok, key=lambda k: res["grid"][k]["design_bot_recall"]["pct"]) if ok else None
    print("chosen", res["chosen"])
    (HERE / "zero_day_r4_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def test():
    dz = json.loads((HERE / "zero_day_r4_design.json").read_text(encoding="utf-8"))
    sets = {n: setup(n) for n in ("ctu_r4", "lab21", "home23")}
    cfgs = [("no escalation", "none", None, None), ("E2 (R3)", "E2", None, None)]
    if dz["chosen"]:
        p = dz["chosen"].split("p=")[1].split()[0]
        k = int(dz["chosen"].split("k_alt=")[1])
        cfgs.append((dz["chosen"], "E3", dz["thresholds"][p], k))
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R4", "chosen": dz["chosen"],
           "labelled": {k: {"attack": int((sets["ctu_r4"]["att"] & (sets["ctu_r4"]["sites"] == k)).sum()),
                            "benign": int((sets["ctu_r4"]["df"]["benign"].to_numpy()
                                           & (sets["ctu_r4"]["sites"] == k)).sum())} for k in Z.R4},
           "results": {}}
    for tag, mode, thr, k in cfgs:
        row = {}
        for n, d in sets.items():
            al, hosts = run(d, mode, thr, k)
            row[n] = R3.benign_cost(d, al, hosts)
            if n == "ctu_r4":
                row[n].update(R3.bot_metrics(d, al))
            if n == "lab21":
                row[n]["lab_steps"] = R3.lab_steps(d, al)
        l, h = row["lab21"]["benign_flow_fpr"], row["home23"]["benign_flow_fpr"]
        row["owner_pooled_fpr"] = rate(l["k"] + h["k"], l["n"] + h["n"])
        c = row["ctu_r4"]
        row["finish_line_flow_level"] = bool(c["botnet_flow_recall"]["pct"] > 95 and c["benign_flow_fpr"]["pct"] < 5
                                             and row["owner_pooled_fpr"]["pct"] < 5 and len(row["lab21"]["lab_steps"]) == 5)
        res["results"][tag] = row
    (HERE / "zero_day_r4_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    bots = sets["ctu_r4"]["bots"]
    lines = ["| Variant | Malware flows caught | per capture (" + " / ".join(b.split("_")[1] for b in bots) + ") | "
             "Infected hosts | Minutes to first alert | Normal FPR | Normal hosts escalated | Owner FPR | "
             "Lab hosts escalated | Lab steps |", "|" + "---|" * 10]
    for k, r in res["results"].items():
        c = r["ctu_r4"]
        mins = [h.get("minutes_to_first_alert") for h in c["hosts"].values() if h.get("flows")]
        lines.append(f"| {k} | {pc(c['botnet_flow_recall'])} | {' / '.join(pc(c['recall_' + b]) for b in bots)} | "
                     f"{c['infected_hosts_caught']} | {', '.join('-' if m is None else str(m) for m in mins)} | "
                     f"{pc(c['benign_flow_fpr'])} | {c['benign_hosts_escalated']}/{c['benign_hosts']} | "
                     f"{pc(r['owner_pooled_fpr'])} | {r['lab21']['benign_hosts_escalated']}/{r['lab21']['benign_hosts']} | "
                     f"{', '.join(r['lab21']['lab_steps'])} |")
    (HERE / "zero_day_r4_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    {"design": design, "test": test}[sys.argv[1]]()
