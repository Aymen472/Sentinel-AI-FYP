"""Zero-day round R11 (ZERO_DAY_R11_PREREG.md): TLS client fingerprint (JA3) novelty per host.

  extract SET|all : tshark -> _r11_cache/ja3/<set>/<key>.csv (streaming; -M bounds tshark's memory)
  design          : choose the prevalence threshold p on SEEN data only (one run)
  test            : score the unseen R11 set once with the frozen p
A JA3 alert = a ClientHello after the host's learning window whose JA3 is not in the host's baseline AND whose
prevalence among seen benign hosts (leave-one-capture-out) is <= p. A Java flow is a JA3 alert if an alerted
ClientHello has its 5-tuple (either direction) within +-120 s of the flow start after the capture's clock offset.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import zero_day_r2_table as R2  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import rate, wilson  # noqa: E402

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
CACHE = HERE / "_r11_cache"
JA3 = CACHE / "ja3"
LEARN_S = 4 * 3600
LEARN_FRAC = 0.25
TOL_S = 120
PROTOS = "frame,eth,sll,null,vlan,ip,ipv6,tcp,tls"  # only what the ClientHello needs (same JA3s, faster)
GRID = [0, 1, 2, 5, None]  # None = unlimited
SEEN = ("ctu_r2b", "ctu_r3", "ctu_r4", "ctu_r5", "ctu_r6", "ctu_r8")
OWNER = {"lab21": Path("D:/lab_20261221/lab_eth.pcapng"), "home23": Path("D:/live_20261223/live_eth.pcapng")}
EXCLUDE = {"mal_323_trickster"}
TEST = "ctu_r11"
# containers that became permanent services after the R6 gate was written (industrial CNI detector live since
# 29 Dec 2026, citizen-database demo since 30 Dec 2026); they are not lab tests
PERMANENT = {"sentinel-testdb", "sentinel-cni-lab-screen-1", "sentinel-cni-lab-plant-1"}


def pcaps(name):
    if name in OWNER:
        return {name: OWNER[name]}
    spec = Z.CTU_SPECS[name][0]
    return {k: Z.ML / "data" / Z.PCAP_DIRS[name] / f"{k}.pcap" for k in spec}


def extract_one(pcap, out):
    if out.exists():
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    cmd = [TSHARK, "-n", "-r", str(pcap), "-M", "200000", "--only-protocols", PROTOS, "-Y", "tls.handshake.type == 1", "-T", "fields",
           "-E", "separator=,", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst",
           "-e", "tcp.dstport", "-e", "tls.handshake.ja3"]
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write("t,src,sport,dst,dport,ja3\n")
        fh.flush()
        r = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0 and "cut short in the middle of a packet" in r.stderr:
        (out.parent / f"{out.stem}.truncated_tail").write_text(r.stderr[-300:], encoding="utf-8")  # last packet cut
    elif r.returncode != 0:
        raise RuntimeError(f"tshark {pcap}: {r.returncode} {r.stderr[-400:]}")
    tmp.replace(out)


def extract(which, workers=1):
    """Parallel tshark runs; each waits for AC power, >= 2 GB free RAM and no CNI test (zero_day_r6_gate)."""
    from concurrent.futures import ThreadPoolExecutor
    import zero_day_r6_gate as G
    G.LOG, G.MIN_MB = HERE / "zero_day_r11.log", 700  # one streaming tshark at a time (about 200-300 MB)
    G.CORE |= PERMANENT
    names = list(SEEN) + list(OWNER) if which == "all" else [which]
    jobs = [(n, k, p) for n in names for k, p in pcaps(n).items()]
    jobs.sort(key=lambda j: -j[2].stat().st_size)

    def one(j):
        n, k, p = j
        out = JA3 / n / f"{k}.csv"
        if out.exists():
            return
        G.wait_ok(f"ja3_{n}_{k}")
        G.log(f"ja3_{n}_{k}: start")
        extract_one(p, out)
        G.log(f"ja3_{n}_{k}: done")
        print("ja3", n, k, flush=True)
    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(one, jobs))


def ch(name, key):
    f = pd.read_csv(JA3 / name / f"{key}.csv", dtype=str, keep_default_na=False)
    f = f[f["ja3"] != ""].copy()
    # a ClientHello split over frames can list several values; keep the first
    for c in ("src", "dst", "ja3", "sport", "dport"):
        f[c] = f[c].str.split(",").str[0]
    f["t"] = pd.to_numeric(f["t"], errors="coerce")
    f = f.dropna(subset=["t"])
    f["sport"] = pd.to_numeric(f["sport"], errors="coerce").fillna(-1).astype(int)
    f["dport"] = pd.to_numeric(f["dport"], errors="coerce").fillna(-1).astype(int)
    return f.sort_values("t").reset_index(drop=True)


def novel(f, t_lo=None, t_hi=None):
    """Bool per ClientHello: after its host's learning window and JA3 not in the host's baseline."""
    g = f if t_lo is None else f[(f["t"] >= t_lo) & (f["t"] <= t_hi)]
    out = pd.Series(False, index=f.index)
    for h, x in g.groupby("src", sort=False):
        t0, t1 = x["t"].min(), x["t"].max()
        L = min(LEARN_S, (t1 - t0) * LEARN_FRAC)
        base = set(x.loc[x["t"] <= t0 + L, "ja3"])
        out.loc[x.index] = (x["t"] > t0 + L).to_numpy() & ~x["ja3"].isin(base).to_numpy()
    return out.to_numpy()


def benign_hosts(name):
    """(capture key, host ip) pairs that are SEEN benign hosts, with the time range allowed for them."""
    if name in OWNER:
        return None
    spec = Z.CTU_SPECS[name][0]
    return {k: v[0].split(",") for k, v in spec.items() if v[1] == "benign"}


def prevalence_table(owner_train_end):
    """JA3 -> set of (capture, host) seen benign hosts that sent it."""
    tab = {}
    for n in SEEN:
        for k, hs in benign_hosts(n).items():
            f = ch(n, k)
            for j in set(f.loc[f["src"].isin(hs), "ja3"]):
                tab.setdefault(j, set()).add((k, "ctu"))
    for n, end in owner_train_end.items():
        f = ch(n, n)
        for j in set(f.loc[f["t"] <= end, "ja3"]):
            tab.setdefault(j, set()).add((n, "owner"))
    return tab


def ja3_alerts(f, nov, tab, own_key, p):
    if p is None:
        return nov.copy()
    prev = np.array([len(tab.get(j, set()) - {(own_key, "ctu"), (own_key, "owner")}) for j in f["ja3"]])
    return nov & (prev <= p)


def ports(name):
    df = Z.load(name, usecols=lambda c: c.strip() in {"Src Port", "Dst Port", "Protocol", "Src IP", "Dst IP",
                                                      "Timestamp"})
    return df


def to_flows(d, pf, alerted_by_key):
    """alerted_by_key: capture key -> DataFrame of alerted ClientHellos. Returns bool per Java flow and offsets."""
    n = len(d["df"])
    out = np.zeros(n, bool)
    offs = {}
    sites = np.asarray(d["sites"]).astype(str)
    secs = np.asarray(d["secs"], float)
    sp = pd.to_numeric(pf["Src Port"], errors="coerce").fillna(-1).astype(int).to_numpy()
    dp = pd.to_numeric(pf["Dst Port"], errors="coerce").fillna(-1).astype(int).to_numpy()
    pr = pd.to_numeric(pf["Protocol"], errors="coerce").fillna(-1).astype(int).to_numpy()
    src, dst = np.asarray(d["src"]).astype(str), np.asarray(d["dst"]).astype(str)
    for key, (allc, al) in alerted_by_key.items():
        m = np.flatnonzero((sites == key) & (pr == 6))
        idx = {}
        for i in m:
            idx.setdefault((src[i], sp[i], dst[i], dp[i]), []).append(i)
            idx.setdefault((dst[i], dp[i], src[i], sp[i]), []).append(i)
        # label-free clock offset: median (flow start - ClientHello time) over all 5-tuple matches
        diffs = []
        for r in allc.itertuples(index=False):
            for i in idx.get((r.src, r.sport, r.dst, r.dport), ()):
                if np.isfinite(secs[i]):
                    diffs.append(secs[i] - r.t)
        off = float(np.median(diffs)) if diffs else 0.0
        offs[key] = {"offset_s": round(off, 1), "matched_clienthellos": len(diffs), "clienthellos": len(allc)}
        for r in al.itertuples(index=False):
            for i in idx.get((r.src, r.sport, r.dst, r.dport), ()):
                if abs(secs[i] - r.t - off) <= TOL_S:
                    out[i] = True
    return out, offs


def _boot(pairs, n=2000, seed=20270101):
    if not pairs:
        return None
    rng = np.random.default_rng(seed)
    k, m = np.array([x[0] for x in pairs], float), np.array([x[1] for x in pairs], float)
    b = []
    for _ in range(n):
        s = rng.integers(0, len(pairs), len(pairs))
        b.append(100 * k[s].sum() / max(m[s].sum(), 1))
    return [round(float(np.percentile(b, 2.5)), 3), round(float(np.percentile(b, 97.5)), 3)]


def _boot_mean(vals, n=2000, seed=20270101):
    if not vals:
        return None
    rng = np.random.default_rng(seed)
    v = np.array(vals, float)
    b = [v[rng.integers(0, len(v), len(v))].mean() for _ in range(n)]
    return [round(float(np.percentile(b, 2.5)), 3), round(float(np.percentile(b, 97.5)), 3)]


def _set_rows(name, d, e2, pf, tab, p, owner_window=None):
    """Per site of one set: malware recall / benign FPR for E2, JA3 alone, E2+JA3; plus TLS share."""
    keys = [name] if name in OWNER else list(Z.CTU_SPECS[name][0])
    al_by = {}
    for k in keys:
        if k in EXCLUDE:
            continue
        f = ch(name, k)
        lo, hi = owner_window if owner_window else (None, None)
        nov = novel(f, lo, hi)
        a = ja3_alerts(f, nov, tab, k if name not in OWNER else name, p)
        if owner_window:
            a &= ((f["t"] >= lo) & (f["t"] <= hi)).to_numpy()
        al_by[k] = (f, f[a])
    j, offs = to_flows(d, pf, al_by)
    tls = to_flows(d, pf, {k: (v[0], v[0]) for k, v in al_by.items()})[0]
    rows = {}
    for s in d["normals"]:
        ben = (d["sites"] == s) & d["test"]
        rows[f"{name}:{s}"] = {v: rate((x & ben).sum(), ben.sum()) for v, x in
                               (("E2", e2), ("JA3", j), ("E2+JA3", e2 | j))}
        rows[f"{name}:{s}"]["kind"] = "benign"
    for b in d["bots"]:
        if b in EXCLUDE:
            continue
        a = (d["sites"] == b) & d["att"]
        rows[f"{name}:{b}"] = {v: rate((x & a).sum(), a.sum()) for v, x in (("E2", e2), ("JA3", j), ("E2+JA3", e2 | j))}
        rows[f"{name}:{b}"]["kind"] = "malware"
        rows[f"{name}:{b}"]["tls_share"] = rate((tls & a).sum(), a.sum())
    return rows, offs, j


def _owner_train_end():
    out = {}
    for n in OWNER:
        df = Z.load(n, usecols=lambda c: c.strip() in {"Timestamp", "Src IP", "Dst IP"})
        t = df["_t"][df["benign"].to_numpy() & df["half"].eq("train").to_numpy()]
        out[n] = (float(t.min().value / 1e9), float(t.max().value / 1e9))
    return out


def _summ(rows, v):
    mal = [x[v] for x in rows.values() if x["kind"] == "malware"]
    ben = [x[v] for x in rows.values() if x["kind"] == "benign"]
    return {"malware_pooled": rate(sum(x["k"] for x in mal), sum(x["n"] for x in mal)),
            "malware_pooled_boot95": _boot([(x["k"], x["n"]) for x in mal]),
            "malware_capture_mean": round(float(np.mean([x["pct"] for x in mal])), 3) if mal else None,
            "malware_capture_mean_boot95": _boot_mean([x["pct"] for x in mal]),
            "benign_pooled": rate(sum(x["k"] for x in ben), sum(x["n"] for x in ben)),
            "benign_pooled_boot95": _boot([(x["k"], x["n"]) for x in ben])}


def design():
    import zero_day_r5_table as R5
    R5.evidence = lambda d, n: {}
    own_win = _owner_train_end()
    # ClientHello clock vs flow clock: offsets are estimated per capture in to_flows (label-free)
    tab = prevalence_table({n: w[1] for n, w in own_win.items()})
    # one set in memory at a time (low RAM); every p is scored on it before the next set is loaded
    by_p = {str(p): ({}, {}) for p in GRID}
    for n in list(SEEN) + list(OWNER):
        d = R5.setup(n, half="train") if n in OWNER else R5.setup(n)
        e2, _ = R5.run(d, "E2")
        pf = ports(n)
        for p in GRID:
            r, o, _ = _set_rows(n, d, e2, pf, tab, p, own_win[n] if n in OWNER else None)
            by_p[str(p)][0].update(r)
            by_p[str(p)][1].update(o)
        print("set", n, "done", flush=True)
        del d, e2, pf
    res = {"prereg": "ZERO_DAY_R11_PREREG.md", "grid": {}}
    for p in GRID:
        rows, offs = by_p[str(p)]
        ok = all(x["E2+JA3"]["pct"] < 5 or x["E2+JA3"]["pct"] <= x["E2"]["pct"] for x in rows.values()
                 if x["kind"] == "benign" and x["E2+JA3"]["pct"] is not None)
        key = "unlimited" if p is None else str(p)
        res["grid"][key] = {"allowed": bool(ok), "per_site": rows, "E2": _summ(rows, "E2"), "JA3": _summ(rows, "JA3"),
                            "E2+JA3": _summ(rows, "E2+JA3"), "clock": offs}
        g = res["grid"][key]
        print("p", key, "allowed", ok, "mal E2+JA3", g["E2+JA3"]["malware_pooled"]["pct"], "E2",
              g["E2"]["malware_pooled"]["pct"], "JA3 alone", g["JA3"]["malware_pooled"]["pct"], "ben",
              g["E2+JA3"]["benign_pooled"]["pct"], "worst", max((x["E2+JA3"]["pct"], k) for k, x in rows.items()
                                                                  if x["kind"] == "benign" and x["E2+JA3"]["pct"]
                                                                  is not None), flush=True)
    ok = [k for k, g in res["grid"].items() if g["allowed"]]
    res["chosen"] = max(ok, key=lambda k: (res["grid"][k]["E2+JA3"]["malware_pooled"]["pct"],
                                           -res["grid"][k]["E2+JA3"]["benign_pooled"]["pct"])) if ok else None
    c = res["chosen"]
    res["design_gain_over_E2"] = bool(c is not None and res["grid"][c]["E2+JA3"]["malware_pooled"]["pct"]
                                      > res["grid"][c]["E2"]["malware_pooled"]["pct"] + 1.0)
    print("chosen", c, "gain", res["design_gain_over_E2"], flush=True)
    (HERE / "zero_day_r11_design.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


def test():
    """The unseen R11 set + owner TEST halves, once, with the frozen p."""
    import zero_day_r3_table as R3
    import zero_day_r5_table as R5
    R5.evidence = lambda d, n: {}
    dz = json.loads((HERE / "zero_day_r11_design.json").read_text(encoding="utf-8"))
    assert dz["chosen"] is not None, "R11 failed at design: the test set stays unscored"
    p = None if dz["chosen"] == "unlimited" else int(dz["chosen"])
    extract(TEST)
    own_win = _owner_train_end()
    tab = prevalence_table({n: w[1] for n, w in own_win.items()})
    res = {"prereg": "ZERO_DAY_R11_PREREG.md", "p": dz["chosen"], "results": {}, "clock": {}}
    d = R5.setup(TEST)
    e2, _ = R5.run(d, "E2")
    rows, offs, j = _set_rows(TEST, d, e2, ports(TEST), tab, p)
    res["clock"].update(offs)
    own = {}
    for n in OWNER:
        do = R5.setup(n)  # TEST half
        e2o, _ = R5.run(do, "E2")
        f = ch(n, n)
        nov = novel(f)  # learning from the start of the whole capture
        a = ja3_alerts(f, nov, tab, n, p) & (f["t"] > own_win[n][1]).to_numpy()  # score the TEST half only
        jo, o = to_flows(do, ports(n), {n: (f, f[a])})
        res["clock"].update(o)
        own[n] = (do, e2o, jo)
    res["labelled"] = {k: {"attack": int((d["att"] & (d["sites"] == k)).sum()),
                           "benign": int((d["df"]["benign"].to_numpy() & (d["sites"] == k)).sum())} for k in Z.R11}
    res["per_site"] = rows
    for v, al in (("E2 (live rule)", e2), ("JA3 alone", j), ("E2+JA3", e2 | j)):
        r = _summ(rows, {"E2 (live rule)": "E2", "JA3 alone": "JA3", "E2+JA3": "E2+JA3"}[v])
        r.update(R3.bot_metrics(d, al))
        k_, n_ = (int(x) for x in r["infected_hosts_caught"].split("/"))
        r["infected_hosts_caught_wilson95"] = wilson(k_, n_)
        oa = {n: (x[1] if v.startswith("E2 (") else x[2] if v == "JA3 alone" else x[1] | x[2]) for n, x in own.items()}
        kk = sum(int((oa[n] & own[n][0]["test"]).sum()) for n in OWNER)
        nn = sum(int(own[n][0]["test"].sum()) for n in OWNER)
        r["owner_fpr"] = rate(kk, nn)
        r["owner_fpr_each"] = {n: rate((oa[n] & own[n][0]["test"]).sum(), own[n][0]["test"].sum()) for n in OWNER}
        r["lab_steps"] = R3.lab_steps(own["lab21"][0], oa["lab21"])
        res["results"][v] = r
        print(v, r["malware_pooled"]["pct"], r["malware_pooled_boot95"], r["malware_capture_mean"],
              r["malware_capture_mean_boot95"], r["benign_pooled"]["pct"], r["owner_fpr"]["pct"], r["lab_steps"],
              flush=True)
    e, c = res["results"]["E2 (live rule)"], res["results"]["E2+JA3"]
    res["pass"] = {
        "a_gain_over_E2_gt_1pt": bool(c["malware_pooled"]["pct"] > e["malware_pooled"]["pct"] + 1.0),
        "b_normals_ok": all(x["E2+JA3"]["pct"] < 5 or x["E2+JA3"]["pct"] <= x["E2"]["pct"] for x in rows.values()
                            if x["kind"] == "benign" and x["E2+JA3"]["pct"] is not None),
        "c_owner_under_5": bool(c["owner_fpr"]["pct"] < 5),
        "d_lab_A1_A5": len(c["lab_steps"]) == 5}
    res["passed"] = all(res["pass"].values())
    (HERE / "zero_day_r11_table.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    pc = lambda r: "-" if r is None or r.get("pct") is None else f"{r['pct']}%"  # noqa: E731
    mk = [k for k, x in rows.items() if x["kind"] == "malware"]
    lines = ["| Variant | Malware flows (bootstrap 95%) | Mean over captures (95%) | per capture (" +
             " / ".join(k.split("_")[2] for k in mk) + ") | Infected hosts | Normal FPR (95%) | Owner FPR | Lab steps |",
             "|" + "---|" * 8]
    for v, r in res["results"].items():
        key = {"E2 (live rule)": "E2", "JA3 alone": "JA3", "E2+JA3": "E2+JA3"}[v]
        lines.append(f"| {v} | {pc(r['malware_pooled'])} ({r['malware_pooled_boot95']}) | {r['malware_capture_mean']}% "
                     f"({r['malware_capture_mean_boot95']}) | {' / '.join(pc(rows[k][key]) for k in mk)} | "
                     f"{r['infected_hosts_caught']} | {pc(r['benign_pooled'])} ({r['benign_pooled_boot95']}) | "
                     f"{pc(r['owner_fpr'])} | {', '.join(r['lab_steps'])} |")
    lines.append("")
    lines.append("TLS share of malware flows: " + ", ".join(f"{k.split(':')[1]} {pc(rows[k]['tls_share'])}" for k in mk))
    lines.append(f"Passed: {res['passed']} {res['pass']}")
    (HERE / "zero_day_r11_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "extract":
        extract(sys.argv[2])
    elif cmd == "design":
        design()
    elif cmd == "test":
        test()
    elif cmd == "run_design":  # detached: seen extraction, then the single design run, logged to zero_day_r11.log
        import traceback
        import zero_day_r6_gate as G
        G.LOG, G.MIN_MB = HERE / "zero_day_r11.log", 2048
        G.CORE |= PERMANENT
        try:
            extract("all")
            G.MIN_MB = 700  # design loads one set at a time; equivalence shown on ctu_r2b (2 Jan 2027)
            G.wait_ok("design")
            G.log("design: start")
            design()
            G.log("ZERO_DAY_R11_DESIGN_DONE")
        except Exception:
            G.log("STOP: " + traceback.format_exc().replace("\n", " | ")[-1500:])
    else:
        raise SystemExit("usage: extract SET|all | design | test")
