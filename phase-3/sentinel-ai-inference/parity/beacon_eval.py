"""Beacon detector: threshold on benign data only, then host-window and flow false-alarm / recall numbers.

Threshold sources (benign only): CICIDS2017 Mon-Thu Java flows (host-windows with no attack flow), and the TRAIN half
of the owner's 21 Dec lab and 23 Dec home captures (zero_day_sets). For each source the score that at most 1% (op1)
or 5% (op5) of its benign host-windows exceed is found; the threshold is the highest of these, so every source stays
within its budget. A host-window alerts when its score is ABOVE the threshold.
Benign host-window = no attack-labelled flow by that host in the window (CICIDS "DROP" rows, flows with no labelled
twin, do not make a window non-benign). Recall is measured only for the botnet target: Friday CICIDS "Botnet" flows
(PREVIOUSLY SEEN: this day was studied many times) and CSE-CIC-IDS2018 flows to/from the Bot controller.
Host = private source address (the initiator of the flow), window = beacon_detector.WINDOW_S sliding by STEP_S.
Two variants: "raw" (nothing excluded) and "infra" (multicast/broadcast destinations and DNS/NTP to a private
resolver excluded); both are reported.
Output: beacon_eval.json + _beacon_cache/<set>_flags.npz (per-flow flags, same row order as zero_day_sets.load).
Usage (Phase 2 venv): python beacon_eval.py [sets ...]
"""
from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "phase-2" / "sentinel-ai-ml"))
import beacon_detector as B  # noqa: E402
import zero_day_sets as Z  # noqa: E402
import generalisation_v6 as G  # noqa: E402

CACHE = HERE / "_beacon_cache"
CACHE.mkdir(exist_ok=True)
COLS = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Total Length of Fwd Packet",
        "Total Length of Bwd Packet"]
VARIANTS = {"raw": B.BeaconConfig(), "infra": B.BeaconConfig(exclude_infra=True)}
FPRS = {"op1": 0.01, "op5": 0.05}
ALL_SETS = Z.CICIDS_TRAIN_DAYS + ["cicids_friday", "lab21", "home23", "cse18"]


def private(ips):
    u = pd.unique(ips)
    m = {}
    for x in u:
        try:
            m[x] = ipaddress.ip_address(x).is_private
        except ValueError:
            m[x] = False
    return pd.Series(ips).map(m).to_numpy(bool)


def wilson(k, n):
    if not n:
        return [None, None]
    lo, hi = G.wilson(int(k), int(n))
    return [round(100 * lo, 3), round(100 * hi, 3)]


def target(name, df):
    """Botnet flows whose recall is measured (all other attack flows only leave the benign counts)."""
    if name == "cicids_friday":
        return df["Label"].astype(str).str.strip().eq("Botnet").to_numpy()
    if name == "cse18":
        return df["attack"].to_numpy()
    return np.zeros(len(df), dtype=bool)


def host_windows(nf, meta, ch, cfg):
    """All (private src, window) pairs that have >= 1 flow, with score (0 if no scored channel), attack flag
    (any attack flow by that src in the window) and half (of the window's start)."""
    per = cfg.window_s // cfg.step_s
    ok = np.isfinite(nf["t"].to_numpy()) & private(nf["src"].to_numpy())
    base = np.floor(nf["t"].to_numpy()[ok] / cfg.step_s).astype(np.int64)
    parts = [pd.DataFrame({"src": nf["src"].to_numpy()[ok], "win": base - k, "attack": meta["attack"][ok],
                           "target": meta["target"][ok]}) for k in range(per)]
    hw = pd.concat(parts).groupby(["src", "win"]).agg(attack=("attack", "any"), target=("target", "any")).reset_index()
    hs = B.host_scores(ch)[["src", "win", "score"]] if not ch.empty else pd.DataFrame(columns=["src", "win", "score"])
    hw = hw.merge(hs, on=["src", "win"], how="left").fillna({"score": 0.0})
    return hw


def process(name):
    df = Z.load(name, usecols=lambda c: c.strip() in COLS + ["Label"])
    nf = B.normalise(df)
    meta = {"attack": df["attack"].to_numpy(), "benign": df["benign"].to_numpy(), "half": df["half"].to_numpy(),
            "t": df["_t"], "target": target(name, df)}
    df["target"] = meta["target"]
    out = {}
    for v, cfg in VARIANTS.items():
        ch = B.channel_scores(nf, cfg)
        hw = host_windows(nf, meta, ch, cfg)
        if name in ("lab21", "home23"):  # window half by the window start time vs the flow split
            tr_max = df.loc[df["half"].eq("train"), "_t"].max()
            ws = pd.to_datetime(hw["win"] * cfg.step_s, unit="s")
            hw["half"] = np.where(ws <= tr_max, "train", "test")
        else:
            hw["half"] = ""
        out[v] = (ch, hw)
    return df, nf, out


def thresholds(hwtabs):
    res = {}
    for v in VARIANTS:
        per_src = {}
        for src_name, frames in hwtabs.items():
            s = pd.concat([f[v] for f in frames])
            s = s[~s["attack"]]
            if src_name != "cicids_monthu":
                s = s[s["half"] == "train"]
            per_src[src_name] = {"benign_host_windows": int(len(s))}
            for op, r in FPRS.items():
                per_src[src_name][op] = float(np.quantile(s["score"].to_numpy(), 1 - r, method="higher")) if len(s) else 0.0
        res[v] = {"per_source": per_src, **{op: max(p[op] for p in per_src.values()) for op in FPRS}}
    return res


def metrics(name, df, nf, out, thr):
    r = {}
    for v, cfg in VARIANTS.items():
        ch, hw = out[v]
        r[v] = {}
        for op in FPRS:
            t = thr[v][op]
            hw_flag = hw["score"] > t
            ff = B.flow_flags(nf, ch[ch["score"] > t], -np.inf, cfg) if not ch.empty else np.zeros(len(nf), bool)
            np.savez_compressed(CACHE / f"{name}_{v}_{op}_flags.npz", flags=ff)
            ben_hw = ~hw["attack"]
            if name in ("lab21", "home23"):
                ben_hw &= hw["half"].eq("test")
                ben_f = df["benign"].to_numpy() & df["half"].eq("test").to_numpy()
            else:
                ben_f = df["benign"].to_numpy()
            att_f = df["target"].to_numpy()
            k, n = int((hw_flag & ben_hw).sum()), int(ben_hw.sum())
            fk, fn = int((ff & ben_f).sum()), int(ben_f.sum())
            m = {"threshold": t, "benign_host_windows": n, "benign_host_window_alerts": k,
                 "host_window_fpr_pct": round(100 * k / max(n, 1), 3), "host_window_fpr_wilson95": wilson(k, n),
                 "benign_flows": fn, "benign_flow_alerts": fk, "flow_fpr_pct": round(100 * fk / max(fn, 1), 3),
                 "flow_fpr_wilson95": wilson(fk, fn)}
            if att_f.any():
                ahw = hw["target"]
                ak, an = int((hw_flag & ahw).sum()), int(ahw.sum())
                hosts = hw.loc[ahw, "src"].unique()
                caught = hw.loc[ahw & hw_flag, "src"].unique()
                tk, tn = int((ff & att_f).sum()), int(att_f.sum())
                m.update({"attack_host_windows": an, "attack_host_windows_caught": ak,
                          "host_window_recall_pct": round(100 * ak / max(an, 1), 3),
                          "attack_hosts": int(len(hosts)), "attack_hosts_caught": int(len(caught)),
                          "attack_flows": tn, "attack_flows_caught": tk,
                          "flow_recall_pct": round(100 * tk / max(tn, 1), 3), "flow_recall_wilson95": wilson(tk, tn)})
            r[v][op] = m
    return r


def main():
    sets = sys.argv[1:] or [s for s in ALL_SETS if s != "cse18" or any(Z.CSE18_FLOWS.glob("*_Flow.csv"))]
    hwtabs = {"cicids_monthu": [], "lab21_train": [], "home23_train": []}
    cache = {}
    for s in sets:
        df, nf, out = process(s)
        print("processed", s, len(df), flush=True)
        key = "cicids_monthu" if s in Z.CICIDS_TRAIN_DAYS else f"{s}_train" if s in ("lab21", "home23") else None
        if key:
            hwtabs[key].append({v: out[v][1] for v in VARIANTS})
        cache[s] = (df[["attack", "benign", "half", "_t", "target"]], nf, out)
    thr = thresholds({k: v for k, v in hwtabs.items() if v})
    res = {"what": __doc__.split("\n")[0], "window_s": B.WINDOW_S, "step_s": B.STEP_S, "min_conn": B.MIN_CONN,
           "thresholds": thr, "sets": {}}
    for s, (df, nf, out) in cache.items():
        res["sets"][s] = metrics(s, df, nf, out, thr)
    (HERE / "beacon_eval.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
