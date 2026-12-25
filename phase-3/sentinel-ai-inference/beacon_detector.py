"""Host-behaviour (beaconing) detector for botnet command-and-control traffic. Research module, not in the live path.

Botnet malware (e.g. Ares, Zeus) "phones home": one infected host opens many small, similar connections to the same
server and port at regular intervals. One such flow looks normal on its own, so a per-flow model misses it; the
pattern only shows when the flows of one (source, destination, port, protocol) channel are looked at together.

Score (RITA-style, every part in [0, 1], 1 = perfectly regular):
  timing  = mean(1 - |Bowley skew of gaps|, 1 - min(1, MAD(gaps) / (median gap + 1 s)), min(1, n / N_FULL))
  size    = mean(1 - |Bowley skew of bytes|, 1 - min(1, MAD(bytes) / (median bytes + 1)), 1 - min(1, median bytes / 65535))
  channel score = (timing + size) / 2, for channels with at least MIN_CONN flows in a window; else 0.
Windows: WINDOW_S long, starting every STEP_S (sliding). A host's score in a window is its highest channel score.
The +1 s / +1 byte terms keep the ratios finite for bursts (Java CICFlowMeter start times have 1 s resolution).

The threshold is never chosen here: it is set on benign data only (see parity/beacon_eval.py).
Exclusions (optional, reported separately): destinations that are multicast/broadcast (one-way LAN announcements, cannot
be a C2 server) and DNS/NTP to a private-address resolver (the home/lab router). Nothing else is allow-listed.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import numpy as np
import pandas as pd

WINDOW_S = 1800
STEP_S = 900
MIN_CONN = 6
N_FULL = 20
KEY = ["src", "dst", "dport", "proto"]


@dataclass
class BeaconConfig:
    window_s: int = WINDOW_S
    step_s: int = STEP_S
    min_conn: int = MIN_CONN
    n_full: int = N_FULL
    exclude_infra: bool = False


def _is_multicast_or_broadcast(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_multicast:
        return True
    return a.version == 4 and (ip == "255.255.255.255" or ip.endswith(".255"))


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def infra_mask(dst: pd.Series, dport: pd.Series, proto: pd.Series) -> np.ndarray:
    """True for flows the optional exclusion removes: multicast/broadcast destinations, DNS (53) and NTP (123) to a
    private-address server."""
    d = dst.astype(str)
    uniq = pd.unique(d)
    mb = dict(zip(uniq, (_is_multicast_or_broadcast(x) for x in uniq)))
    pv = dict(zip(uniq, (_is_private(x) for x in uniq)))
    is_mb = d.map(mb).to_numpy(bool)
    dns_ntp = dport.isin([53, 123]).to_numpy() & d.map(pv).to_numpy(bool)
    return is_mb | dns_ntp


def normalise(flows: pd.DataFrame) -> pd.DataFrame:
    """Java CICFlowMeter / CICIDS column names -> src, dst, dport, proto, t (epoch s), bytes. Keeps the row order."""
    c = {k.strip(): k for k in flows.columns}

    def col(*names):
        for n in names:
            if n in c:
                return flows[c[n]]
        raise KeyError(names)

    ts = col("Timestamp").astype(str)
    t = pd.to_datetime(ts, format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    if t.isna().mean() > 0.5:
        t = pd.to_datetime(ts, format="ISO8601", errors="coerce")
    if t.isna().mean() > 0.5:
        t = pd.to_datetime(ts, dayfirst=True, errors="coerce")
    fwd = pd.to_numeric(col("Total Length of Fwd Packet", "Total Length of Fwd Packets", "TotLen Fwd Pkts"), errors="coerce")
    bwd = pd.to_numeric(col("Total Length of Bwd Packet", "Total Length of Bwd Packets", "TotLen Bwd Pkts"), errors="coerce")
    out = pd.DataFrame({
        "src": col("Src IP").astype(str).to_numpy(),
        "dst": col("Dst IP").astype(str).to_numpy(),
        "dport": pd.to_numeric(col("Dst Port", "Destination Port"), errors="coerce").fillna(-1).astype(int).to_numpy(),
        "proto": pd.to_numeric(col("Protocol"), errors="coerce").fillna(-1).astype(int).to_numpy(),
        "t": (t.astype("int64") / 1e9).where(t.notna()).to_numpy(),
        "bytes": (fwd.fillna(0) + bwd.fillna(0)).to_numpy(dtype="float64"),
    })
    return out


def _bowley(q1, q2, q3):
    den = q3 - q1
    with np.errstate(divide="ignore", invalid="ignore"):
        b = np.where(den > 0, (q3 + q1 - 2 * q2) / den, 0.0)
    return np.abs(np.clip(b, -1, 1))


def _group_stats(g: pd.core.groupby.DataFrameGroupBy, col: str) -> pd.DataFrame:
    q = g[col].quantile([0.25, 0.5, 0.75]).unstack()
    q.columns = ["q1", "q2", "q3"]
    return q


def channel_scores(nf: pd.DataFrame, cfg: BeaconConfig | None = None) -> pd.DataFrame:
    """One row per (channel, window) with n >= min_conn: n, gap and size statistics, timing/size/total score.
    nf = normalise(...) output. Window w covers [w*step, w*step + window)."""
    cfg = cfg or BeaconConfig()
    d = nf[np.isfinite(nf["t"])].copy()
    if cfg.exclude_infra:
        d = d[~infra_mask(d["dst"], d["dport"], d["proto"])]
    if d.empty:
        return pd.DataFrame(columns=KEY + ["win", "n", "score", "timing", "size"])
    per = cfg.window_s // cfg.step_s
    base = np.floor(d["t"].to_numpy() / cfg.step_s).astype(np.int64)
    parts = []
    for k in range(per):  # each flow is in `per` overlapping windows
        parts.append(d.assign(win=base - k))
    x = pd.concat(parts, ignore_index=True)
    x = x.sort_values(KEY + ["win", "t"], kind="stable")
    n = x.groupby(KEY + ["win"], sort=False)["t"].transform("size")
    x = x[n.to_numpy() >= cfg.min_conn]
    if x.empty:
        return pd.DataFrame(columns=KEY + ["win", "n", "score", "timing", "size"])
    gkey = KEY + ["win"]
    same = (x[gkey].shift(1) == x[gkey]).all(axis=1).to_numpy()
    gap = np.where(same, x["t"].diff().to_numpy(), np.nan)
    x = x.assign(gap=gap)
    g = x.groupby(gkey, sort=False)
    res = g.size().rename("n").to_frame()
    tq = _group_stats(g, "gap")
    bq = _group_stats(g, "bytes")
    x = x.join(tq.rename(columns=lambda c: "g" + c), on=gkey).join(bq.rename(columns=lambda c: "b" + c), on=gkey)
    x = x.assign(gdev=(x["gap"] - x["gq2"]).abs(), bdev=(x["bytes"] - x["bq2"]).abs())
    g = x.groupby(gkey, sort=False)
    gmad = g["gdev"].median()
    bmad = g["bdev"].median()
    res = res.join(tq).join(bq.rename(columns=lambda c: "b" + c))
    res["gap_median_s"] = res["q2"]
    res["gap_mad_s"] = gmad
    res["bytes_median"] = res["bq2"]
    res["bytes_mad"] = bmad
    t_skew = 1 - _bowley(res["q1"].to_numpy(), res["q2"].to_numpy(), res["q3"].to_numpy())
    t_mad = 1 - np.minimum(1, res["gap_mad_s"].fillna(0).to_numpy() / (res["q2"].fillna(0).to_numpy() + 1.0))
    t_cnt = np.minimum(1, res["n"].to_numpy() / cfg.n_full)
    b_skew = 1 - _bowley(res["bq1"].to_numpy(), res["bq2"].to_numpy(), res["bq3"].to_numpy())
    b_mad = 1 - np.minimum(1, res["bytes_mad"].fillna(0).to_numpy() / (res["bq2"].to_numpy() + 1.0))
    b_small = 1 - np.minimum(1, res["bq2"].to_numpy() / 65535.0)
    res["timing"] = (t_skew + t_mad + t_cnt) / 3
    res["size"] = (b_skew + b_mad + b_small) / 3
    res["score"] = (res["timing"] + res["size"]) / 2
    keep = ["n", "gap_median_s", "gap_mad_s", "bytes_median", "bytes_mad", "timing", "size", "score"]
    return res[keep].reset_index()


def host_scores(ch: pd.DataFrame) -> pd.DataFrame:
    """Highest channel score per (src host, window), with the channel that gave it."""
    if ch.empty:
        return pd.DataFrame(columns=["src", "win", "score", "dst", "dport", "proto", "n"])
    i = ch.groupby(["src", "win"])["score"].idxmax()
    return ch.loc[i, ["src", "win", "score", "dst", "dport", "proto", "n"]].reset_index(drop=True)


def flow_flags(nf: pd.DataFrame, ch: pd.DataFrame, threshold: float, cfg: BeaconConfig | None = None) -> np.ndarray:
    """True for each flow (row of nf) that belongs to a channel whose score >= threshold in any window that contains
    the flow's start time."""
    cfg = cfg or BeaconConfig()
    hot = ch[ch["score"] >= threshold]
    flag = np.zeros(len(nf), dtype=bool)
    if hot.empty:
        return flag
    per = cfg.window_s // cfg.step_s
    base = np.floor(np.nan_to_num(nf["t"].to_numpy(), nan=-1e18) / cfg.step_s).astype(np.int64)
    hot_set = pd.MultiIndex.from_frame(hot[KEY + ["win"]])
    for k in range(per):
        idx = pd.MultiIndex.from_arrays([nf["src"], nf["dst"], nf["dport"], nf["proto"], base - k], names=KEY + ["win"])
        flag |= idx.isin(hot_set)
    if cfg.exclude_infra:
        flag &= ~infra_mask(nf["dst"], nf["dport"], nf["proto"])
    flag &= np.isfinite(nf["t"].to_numpy())
    return flag
