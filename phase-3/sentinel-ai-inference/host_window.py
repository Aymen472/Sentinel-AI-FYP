"""Per-host 15-minute behaviour windows (zero-day round R6 idea class: a supervised host-window model trained on
many malware families and normal networks).

A flow belongs to each *local* (private, unicast) endpoint it has. For every (local host, 15-min bin) the features
below describe how the host behaved in that bin. No IP address or port number is a feature itself, so the model
cannot memorise a capture's addresses; ports only enter as shares (DNS, standard, non-standard, UDP).

Persistence features look back over the host's last 6 hours (24 bins, current bin included) and use only the past,
so they can be computed live at the end of each bin.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

import numpy as np
import pandas as pd

BIN_S = 900
LOOKBACK_BINS = 24
STD_PORTS = (53, 80, 123, 443)

FEATURES = [
    "log_n", "log_peers", "log_dports", "peer_entropy", "port_entropy", "top_peer_share", "top_port_share",
    "udp_share", "nonstd_share", "dns_share", "zero_payload_share", "small_share", "public_share",
    "mean_log_dur", "mean_log_bytes", "log_out_in", "iat_cv", "persist_max", "persist_mean", "new_peer_share",
]


@lru_cache(maxsize=200_000)
def _local(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not (a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local)


@lru_cache(maxsize=200_000)
def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def _entropy(g: pd.DataFrame, key: list[str], col: str) -> pd.Series:
    c = g.groupby(key + [col], sort=False).size()
    tot = c.groupby(level=list(range(len(key)))).transform("sum")
    p = c / tot
    return (-(p * np.log2(p))).groupby(level=list(range(len(key)))).sum()


def endpoint_rows(src, dst, dport, proto, secs, fwd_bytes, bwd_bytes, fwd_pkts, bwd_pkts, dur,
                  extra_local=()) -> pd.DataFrame:
    """One row per (flow, local endpoint). `flow` is the flow's position in the inputs. `extra_local`: addresses that
    are hosts of the monitored network although not private (CTU-13: the university's 147.32.84.x bot hosts)."""
    src = np.asarray(src, dtype=object).astype(str)
    dst = np.asarray(dst, dtype=object).astype(str)
    base = pd.DataFrame({
        "flow": np.arange(len(src)), "dport": pd.to_numeric(pd.Series(dport), errors="coerce").fillna(-1).astype(int),
        "proto": pd.to_numeric(pd.Series(proto), errors="coerce").fillna(-1).astype(int),
        "t": pd.to_numeric(pd.Series(secs), errors="coerce"),
        "fb": pd.to_numeric(pd.Series(fwd_bytes), errors="coerce").fillna(0).clip(lower=0),
        "bb": pd.to_numeric(pd.Series(bwd_bytes), errors="coerce").fillna(0).clip(lower=0),
        "pk": (pd.to_numeric(pd.Series(fwd_pkts), errors="coerce").fillna(0)
               + pd.to_numeric(pd.Series(bwd_pkts), errors="coerce").fillna(0)),
        "dur": pd.to_numeric(pd.Series(dur), errors="coerce").fillna(0).clip(lower=0),
    })
    keep = (base["proto"] != 0) & base["t"].notna()  # Protocol 0 rows are non-IP frames misread by CICFlowMeter
    ex = set(extra_local)
    ls = np.array([_local(x) or x in ex for x in src]) & keep.to_numpy()
    ld = np.array([_local(x) or x in ex for x in dst]) & keep.to_numpy()
    a = base[ls].assign(host=src[ls], peer=dst[ls], out=base["fb"][ls], inn=base["bb"][ls])
    b = base[ld].assign(host=dst[ld], peer=src[ld], out=base["bb"][ld], inn=base["fb"][ld])
    rows = pd.concat([a, b], ignore_index=True)
    rows["bin"] = np.floor(rows["t"] / BIN_S).astype("int64")
    return rows


def window_features(rows: pd.DataFrame) -> pd.DataFrame:
    """Features per (host, bin), indexed by (host, bin)."""
    if rows.empty:
        return pd.DataFrame(columns=FEATURES, index=pd.MultiIndex.from_arrays([[], []], names=["host", "bin"]))
    r = rows
    k = ["host", "bin"]
    r = r.assign(udp=(r["proto"] == 17), dns=(r["dport"] == 53), nonstd=~r["dport"].isin(STD_PORTS),
                 zero=(r["out"] + r["inn"]) == 0, small=r["pk"] <= 2,
                 pub=np.array([_public(x) for x in r["peer"]], dtype=bool),
                 ldur=np.log1p(r["dur"] / 1e6), lbytes=np.log1p(r["out"] + r["inn"]))
    g = r.groupby(k, sort=True)
    f = pd.DataFrame({
        "n": g.size(), "peers": g["peer"].nunique(), "dports": g["dport"].nunique(),
        "udp_share": g["udp"].mean(), "nonstd_share": g["nonstd"].mean(), "dns_share": g["dns"].mean(),
        "zero_payload_share": g["zero"].mean(), "small_share": g["small"].mean(), "public_share": g["pub"].mean(),
        "mean_log_dur": g["ldur"].mean(), "mean_log_bytes": g["lbytes"].mean(),
        "out": g["out"].sum(), "inn": g["inn"].sum(),
    })
    f["log_n"], f["log_peers"], f["log_dports"] = np.log1p(f["n"]), np.log1p(f["peers"]), np.log1p(f["dports"])
    f["log_out_in"] = np.log1p(f["out"]) - np.log1p(f["inn"])
    f["peer_entropy"] = _entropy(r, k, "peer")
    f["port_entropy"] = _entropy(r, k, "dport")
    f["top_peer_share"] = r.groupby(k + ["peer"], sort=False).size().groupby(level=[0, 1]).max() / f["n"]
    f["top_port_share"] = r.groupby(k + ["dport"], sort=False).size().groupby(level=[0, 1]).max() / f["n"]
    rs = r.sort_values(k + ["t"])
    d = rs.groupby(k, sort=False)["t"].diff()
    iat = d.groupby([rs["host"], rs["bin"]])
    f["iat_cv"] = (iat.std() / iat.mean().replace(0, np.nan)).reindex(f.index).fillna(0).clip(upper=20)
    # persistence of the window's peers over the host's last 24 bins (causal)
    hp = r[["host", "peer", "bin"]].drop_duplicates().sort_values(["host", "peer", "bin"])
    bins = hp["bin"].to_numpy()
    grp = (hp["host"] + "|" + hp["peer"]).to_numpy()
    start = np.r_[0, np.flatnonzero(grp[1:] != grp[:-1]) + 1]
    gid = np.repeat(np.arange(len(start)), np.diff(np.r_[start, len(grp)]))
    persist = np.empty(len(hp), dtype=float)
    first = np.empty(len(hp), dtype=bool)
    for s, e in zip(start, np.r_[start[1:], len(grp)]):
        b = bins[s:e]
        lo = np.searchsorted(b, b - LOOKBACK_BINS + 1, side="left")
        persist[s:e] = (np.arange(e - s) - lo + 1) / LOOKBACK_BINS
        first[s:e] = np.r_[True, (b[1:] - b[:-1]) >= LOOKBACK_BINS]
    del gid
    hp = hp.assign(persist=persist, new=first)
    pg = hp.groupby(["host", "bin"], sort=True)
    f["persist_max"], f["persist_mean"] = pg["persist"].max(), pg["persist"].mean()
    f["new_peer_share"] = pg["new"].mean()
    return f[FEATURES + ["n"]].fillna(0)


def flow_windows(rows: pd.DataFrame, n_flows: int, score: pd.Series) -> np.ndarray:
    """Per flow: the highest window score over its local endpoints (NaN if the flow has no local endpoint)."""
    s = score.reindex(pd.MultiIndex.from_arrays([rows["host"], rows["bin"]])).to_numpy(dtype=float)
    out = np.full(n_flows, np.nan)
    np.fmax.at(out, rows["flow"].to_numpy(), s)
    return out
