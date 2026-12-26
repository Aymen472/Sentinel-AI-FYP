"""Zero-day round 5: persistent-channel host evidence added to host escalation (pre-registration in
ZERO_DAY_ROUNDS.md, section R5).

  python zero_day_r5_table.py design  -> chooses (bins, port rule, k_alt) on SEEN data only; writes
                                         zero_day_r5_design.json. Never reads ctu_r5.
  python zero_day_r5_table.py test    -> final R5 numbers (ctu_r5 + owner lab21 / home23 held-out halves);
                                         writes zero_day_r5_table.json / .md
Base: v11m + beacon v2, per-site calibration, with R3 escalation E2 (k=20, share 0.3) unchanged.
E5 = E2 OR (a base alert on a flow whose host is "channel-suspect" at that time AND >= k_alt base alerts in 30 min).
Channel-suspect: in the last 6 hours the host has a channel (dst IP, dst port) to a public address that was never in a
DNS answer to that host before the channel's first flow, on a port outside {53, 80, 123, 443} (rule "nonstd") or any
port (rule "any"), and that channel was active in at least B distinct 15-minute bins of those 6 hours.
Quiet malware (R4: Dridex talks to hard-coded C2 addresses on ports 4343/4443/4843 for days) motivates it.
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
import dns_host_evidence as D  # noqa: E402
import host_escalation as E  # noqa: E402
import zero_day_r3_table as R3  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import BUDGET, CAL_FRAC, alert, rate, site_thr  # noqa: E402

R3.COLS = R3.COLS + ["Dst Port"]
DATA = Z.HERE.parents[2] / "phase-2" / "sentinel-ai-ml" / "data"
OWNER_PCAP = {"lab21": Path("D:/lab_20261221/lab_eth.pcapng"), "home23": Path("D:/live_20261223/live_eth.pcapng")}
DNS_CACHE = HERE / "_dns_cache"
PARTS = ["v11m", "beacon2"]
E2 = (20, 0.3)
BIN_S, WIN_S = 900, 6 * 3600
STD_PORTS = {53, 80, 123, 443}
BINS = [8, 12, 16]
PORT_RULES = ["nonstd", "any"]
KALT = [1, 3]
DESIGN_EXCLUDE = {"mal_323_trickster"}  # README host sends only multicast (R4 post-hoc note): not a valid label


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


def channel_suspect(src, dst, dport, secs, dns, bins_min, port_rule):
    """Bool per flow: the flow's source host is channel-suspect at the flow's time (causal)."""
    first_ans = {}
    for c, a, t in zip(dns["client"].astype(str), dns["answers"].astype(str), dns["t"].to_numpy()):
        for ip in a.split(";"):
            if ip:
                k = (c, ip)
                if k not in first_ans or t < first_ans[k]:
                    first_ans[k] = t
    df = pd.DataFrame({"src": src, "dst": dst, "port": dport, "t": secs, "i": np.arange(len(src))}).dropna(subset=["t"])
    pub = np.array([D._public(x) for x in df["dst"]])
    df = df[pub]
    if port_rule == "nonstd":
        df = df[~df["port"].isin(STD_PORTS)]
    marks = {}  # host -> times at which one of its channels reached bins_min
    for (h, d, p), g in df.groupby(["src", "dst", "port"], sort=False):
        t = np.sort(g["t"].to_numpy())
        fa = first_ans.get((h, d))
        if fa is not None and fa <= t[0] + 1:
            continue  # looked up in DNS before the channel started
        b = np.floor(t / BIN_S).astype("int64")
        ub, first_idx = np.unique(b, return_index=True)
        if len(ub) < bins_min:
            continue
        lo = np.searchsorted(ub, ub - WIN_S // BIN_S, side="right")
        cnt = np.arange(len(ub)) - lo + 1
        hit = cnt >= bins_min
        if hit.any():
            marks.setdefault(h, []).extend(t[first_idx[hit]].tolist())
    out = np.zeros(len(src), bool)
    for h, mt in marks.items():
        mt = np.sort(np.asarray(mt))
        m = np.flatnonzero((src == h) & np.isfinite(secs))
        tt = secs[m]
        j = np.searchsorted(mt, tt, side="right")  # marks at or before t
        last = np.where(j > 0, mt[np.maximum(j - 1, 0)], -np.inf)
        out[m] = (j > 0) & (tt - last <= WIN_S)
    return out


def dns_for(d, name, s):
    pcap = OWNER_PCAP[name] if name in OWNER_PCAP else DATA / Z.PCAP_DIRS[name] / f"{s}.pcap"
    return D.dns_records(pcap, DNS_CACHE / f"{name}__{s}.csv")


def evidence(d, name):
    """dict (bins, port_rule) -> bool per flow."""
    dport = pd.to_numeric(d["df"]["Dst Port"], errors="coerce").fillna(-1).astype(int).to_numpy()
    ev = {}
    for bmin in BINS:
        for pr in PORT_RULES:
            e = np.zeros(len(d["df"]), bool)
            for s in np.unique(d["sites"]):
                m = np.flatnonzero(d["sites"] == s)
                e[m] = channel_suspect(d["src"][m], d["dst"][m], dport[m], d["secs"][m], dns_for(d, name, s), bmin, pr)
            ev[(bmin, pr)] = e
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


def run(d, mode, key=None, k_alt=None):
    base, low = base_low(d)
    if mode == "none":
        return base, set()
    alt = d["ev"][key] if mode == "E5" else None
    out = base.copy()
    hosts = set()
    for s in np.unique(d["sites"]):
        m = np.flatnonzero(d["sites"] == s)
        a, h = E.escalate(d["src"][m], d["secs"][m], base[m], low[m], E2[0], min_frac=E2[1],
                          alt=None if alt is None else alt[m], k_alt=k_alt)
        out[m] = a
        hosts |= {(s, x) for x in h}
    return out, hosts


def drop_sites(d, sites):
    keep = ~np.isin(d["sites"], list(sites))
    if keep.all():
        return d
    d = dict(d)
    for k in ("sites", "cal", "test", "att", "src", "dst", "secs"):
        d[k] = d[k][keep]
    d["df"] = d["df"][keep].reset_index(drop=True)
    d["bots"] = [b for b in d["bots"] if b not in sites]
    d["S"] = {p: (v[0][keep],) + tuple(v[1:]) for p, v in d["S"].items()}
    d["ev"] = {k: v[keep] for k, v in d["ev"].items()}
    d["bad_hosts"] = set(d["src"][d["att"]]) | set(d["dst"][d["att"]])
    return d


def clean(d):
    return np.array([x not in d["bad_hosts"] for x in d["src"]])


def key_s(k):
    return f"B={k[0]} {k[1]}"


def design():
    ben = [setup("ctu_r2b"), setup("ctu_r3"), drop_sites(setup("ctu_r4"), DESIGN_EXCLUDE),
           setup("lab21", "train"), setup("home23", "train")]
    res = {"design_sets": [d["name"] for d in ben], "excluded": sorted(DESIGN_EXCLUDE), "grid": {}}
    cfgs = [("none", None, None), ("E2", None, None)] + [("E5", (b, p), k) for b in BINS for p in PORT_RULES
                                                           for k in KALT]
    for mode, key, k in cfgs:
        name = mode if mode != "E5" else f"E5 {key_s(key)} k_alt={k}"
        tk = tn = hk = hn = ak = an = 0
        per = {}
        for d in ben:
            al, hosts = run(d, mode, key, k)
            c = R3.benign_cost(d, al, hosts)
            per[d["name"]] = c
            tk += c["clean_host_flow_fpr"]["k"]; tn += c["clean_host_flow_fpr"]["n"]
            hk += c["benign_hosts_escalated"]; hn += c["benign_hosts"]
            if d["bots"]:
                b = R3.bot_metrics(d, al)
                per[d["name"]]["bots"] = b
                ak += b["botnet_flow_recall"]["k"]; an += b["botnet_flow_recall"]["n"]
        res["grid"][name] = {"per_set": per, "clean_host_flow_fpr": rate(tk, tn),
                             "benign_flow_fpr_per_set": {n: c["benign_flow_fpr"]["pct"] for n, c in per.items()},
                             "benign_hosts_escalated_pct": round(100 * hk / hn, 2) if hn else None,
                             "design_bot_recall": rate(ak, an)}
        g = res["grid"][name]
        print(name, g["design_bot_recall"]["pct"], g["clean_host_flow_fpr"]["pct"], g["benign_hosts_escalated_pct"],
              g["benign_flow_fpr_per_set"], flush=True)
    # R4 lesson: benign flow FPR (not only clean-host FPR) must stay under 5% on EVERY design benign site, and the
    # pooled benign-host escalation share under 1%.
    ok = [k for k, g in res["grid"].items() if k.startswith("E5") and g["benign_hosts_escalated_pct"] <= 1
          and all(c["benign_flow_fpr"]["pct"] < 5 for n, c in g["per_set"].items() if n != "home23_train")
          and g["per_set"]["home23_train"]["benign_flow_fpr"]["pct"]
          <= res["grid"]["E2"]["per_set"]["home23_train"]["benign_flow_fpr"]["pct"]]
    res["chosen"] = max(ok, key=lambda k: res["grid"][k]["design_bot_recall"]["pct"]) if ok else None
    gain = (res["chosen"] is not None and res["grid"][res["chosen"]]["design_bot_recall"]["pct"]
            > res["grid"]["E2"]["design_bot_recall"]["pct"] + 1.0)
    res["design_gain_over_E2"] = bool(gain)
    print("chosen", res["chosen"], "gain", gain)
    (HERE / "zero_day_r5_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def test():
    dz = json.loads((HERE / "zero_day_r5_design.json").read_text(encoding="utf-8"))
    sets = {n: setup(n) for n in ("ctu_r5", "lab21", "home23")}
    cfgs = [("no escalation", "none", None, None), ("E2 (R3)", "E2", None, None)]
    if dz["chosen"]:
        bmin = int(dz["chosen"].split("B=")[1].split()[0])
        pr = dz["chosen"].split()[2]
        k = int(dz["chosen"].split("k_alt=")[1])
        cfgs.append((dz["chosen"], "E5", (bmin, pr), k))
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R5", "chosen": dz["chosen"],
           "labelled": {k: {"attack": int((sets["ctu_r5"]["att"] & (sets["ctu_r5"]["sites"] == k)).sum()),
                            "benign": int((sets["ctu_r5"]["df"]["benign"].to_numpy()
                                           & (sets["ctu_r5"]["sites"] == k)).sum())} for k in Z.R5},
           "results": {}}
    for tag, mode, thr, k in cfgs:
        row = {}
        for n, d in sets.items():
            al, hosts = run(d, mode, thr, k)
            row[n] = R3.benign_cost(d, al, hosts)
            if n == "ctu_r5":
                row[n].update(R3.bot_metrics(d, al))
            if n == "lab21":
                row[n]["lab_steps"] = R3.lab_steps(d, al)
        l, h = row["lab21"]["benign_flow_fpr"], row["home23"]["benign_flow_fpr"]
        row["owner_pooled_fpr"] = rate(l["k"] + h["k"], l["n"] + h["n"])
        c = row["ctu_r5"]
        row["finish_line_flow_level"] = bool(c["botnet_flow_recall"]["pct"] > 95 and c["benign_flow_fpr"]["pct"] < 5
                                             and row["owner_pooled_fpr"]["pct"] < 5 and len(row["lab21"]["lab_steps"]) == 5)
        res["results"][tag] = row
    (HERE / "zero_day_r5_table.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    bots = sets["ctu_r5"]["bots"]
    lines = ["| Variant | Malware flows caught | per capture (" + " / ".join(b.split("_")[1] for b in bots) + ") | "
             "Infected hosts | Minutes to first alert | Normal FPR | Normal hosts escalated | Owner FPR | "
             "Lab hosts escalated | Lab steps |", "|" + "---|" * 10]
    for k, r in res["results"].items():
        c = r["ctu_r5"]
        mins = [h.get("minutes_to_first_alert") for h in c["hosts"].values() if h.get("flows")]
        lines.append(f"| {k} | {pc(c['botnet_flow_recall'])} | {' / '.join(pc(c['recall_' + b]) for b in bots)} | "
                     f"{c['infected_hosts_caught']} | {', '.join('-' if m is None else str(m) for m in mins)} | "
                     f"{pc(c['benign_flow_fpr'])} | {c['benign_hosts_escalated']}/{c['benign_hosts']} | "
                     f"{pc(r['owner_pooled_fpr'])} | {r['lab21']['benign_hosts_escalated']}/{r['lab21']['benign_hosts']} | "
                     f"{', '.join(r['lab21']['lab_steps'])} |")
    (HERE / "zero_day_r5_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    {"design": design, "test": test}[sys.argv[1]]()
