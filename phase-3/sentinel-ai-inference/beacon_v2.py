"""Beacon v2: learned "repeated contact" check per (source host, destination) channel. Research module (zero-day R2).

Beacon v1 scored only REGULAR timing and missed a bot that calls its controller every 0-1 s (CSE-CIC-IDS2018). v2
describes each channel in three window sizes (5, 30, 120 min) with features that also cover very frequent contact:
  count, rate, share of the host's flows that go to this destination, distinct destinations of the host,
  distinct destination ports in the channel, gap median / spread / share of gaps <= 1 s,
  bytes median / spread / share of zero-payload flows, packets median, duration median,
  persistence = active 5-min bins inside the 120-min window.
A gradient-boosted classifier (sklearn HistGradientBoosting) learns bot channels vs normal channels. Every flow gets the
score of its channel in its windows, so the output is per flow (can be OR-combined with a flow model) and per host
(the highest flow score). No IP, port number or address range is a feature; scores do not depend on row order.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

WINDOWS_S = (300, 1800, 7200)
BIN_S = 300


def normalise(flows: pd.DataFrame) -> pd.DataFrame:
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
    num = lambda *n: pd.to_numeric(col(*n), errors="coerce").fillna(0).to_numpy(dtype="float64")  # noqa: E731
    fb = num("Total Length of Fwd Packet", "Total Length of Fwd Packets")
    bb = num("Total Length of Bwd Packet", "Total Length of Bwd Packets")
    return pd.DataFrame({
        "src": col("Src IP").astype(str).to_numpy(), "dst": col("Dst IP").astype(str).to_numpy(),
        "dport": pd.to_numeric(col("Dst Port", "Destination Port"), errors="coerce").fillna(-1).astype(int).to_numpy(),
        "t": (t.astype("int64") / 1e9).where(t.notna()).to_numpy(),
        "bytes": fb + bb,
        "pkts": num("Total Fwd Packet", "Total Fwd Packets") + num("Total Bwd packets", "Total Backward Packets"),
        "dur": num("Flow Duration") / 1e6,
    })


def _window_features(nf: pd.DataFrame, w: int) -> pd.DataFrame:
    d = nf.assign(win=np.floor(nf["t"] / w).astype("int64"), row=np.arange(len(nf)))
    d = d.sort_values(["src", "dst", "win", "t"], kind="stable")
    key = ["src", "dst", "win"]
    same = (d[key].shift(1) == d[key]).all(axis=1).to_numpy()
    d["gap"] = np.where(same, d["t"].diff().to_numpy(), np.nan)
    d["le1"] = np.where(np.isnan(d["gap"]), np.nan, (d["gap"] <= 1).astype(float))
    d["zero"] = (d["bytes"] == 0).astype(float)
    g = d.groupby(key, sort=False)
    f = pd.DataFrame({
        "n": g.size(),
        "ports": g["dport"].nunique(),
        "gap_med": g["gap"].median(),
        "gap_q90": g["gap"].quantile(0.9),
        "gap_le1": g["le1"].mean(),
        "b_med": g["bytes"].median(),
        "b_q90": g["bytes"].quantile(0.9),
        "b_zero": g["zero"].mean(),
        "p_med": g["pkts"].median(),
        "dur_med": g["dur"].median(),
    })
    hs = d.groupby(["src", "win"], sort=False)
    host = pd.DataFrame({"h_n": hs.size(), "h_dsts": hs["dst"].nunique()})
    f = f.join(host, on=["src", "win"])
    f["share"] = f["n"] / f["h_n"]
    f["rate"] = f["n"] / (w / 60.0)
    f["b_spread"] = (f["b_q90"] - f["b_med"]) / (f["b_med"] + 1)
    f["gap_spread"] = (f["gap_q90"] - f["gap_med"]) / (f["gap_med"] + 1)
    if w == max(WINDOWS_S):
        b = d.assign(bin=np.floor(d["t"] / BIN_S).astype("int64")).groupby(key, sort=False)["bin"].nunique()
        f["persist"] = b / (w / BIN_S)
    f = f.drop(columns=["b_q90", "gap_q90", "h_n"])
    f = np.log1p(f.clip(lower=0)).add_prefix(f"w{w // 60}_")
    m = d[key + ["row"]].join(f, on=key)
    return m.set_index("row").sort_index().drop(columns=key)


def features(nf: pd.DataFrame) -> pd.DataFrame:
    """One row per flow of nf (same order): its channel's features in every window size. Flows with no start time get
    NaN (the classifier handles missing values)."""
    ok = np.isfinite(nf["t"].to_numpy())
    out = pd.DataFrame(index=np.arange(len(nf)))
    sub = nf[ok].reset_index(drop=True)
    idx = np.flatnonzero(ok)
    for w in WINDOWS_S:
        f = _window_features(sub, w)
        f.index = idx[f.index.to_numpy()]
        out = out.join(f)
    return out


def host_max(nf: pd.DataFrame, score: np.ndarray) -> pd.Series:
    return pd.Series(score, index=nf["src"].to_numpy()).groupby(level=0).max()
