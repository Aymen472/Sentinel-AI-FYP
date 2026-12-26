"""Host-level escalation (zero-day R3, research module; not wired into the live path).

A host (the flow's Src IP) is escalated at the time of a base alert when it has at least k base alerts in the
preceding WINDOW_S seconds (that alert included). While escalated, its flows whose score passes a LOW threshold are
alerts too. Escalation lasts HOLD_S after the alert that started it, and every later base alert of the host extends it
to HOLD_S after that alert. Only flows at or after the escalation time are affected (causal: nothing is flagged
retroactively). Scores do not depend on row order.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

WINDOW_S = 1800
HOLD_S = 7200


def escalate(src, t, base, low, k, window_s=WINDOW_S, hold_s=HOLD_S, min_frac=0.0, alt=None, k_alt=None):
    """src: host per flow; t: seconds (float, NaN allowed -> never escalated); base, low: bool per flow.
    min_frac: also require that base alerts are at least this share of the host's flows in the same window
    (a busy normal host collects k alerts from a small false-alarm rate; a bot host has a high alert share).
    alt, k_alt (R4): bool per flow, other host evidence at that flow (e.g. DNS); a base alert whose flow has alt=True
    also escalates when the host has at least k_alt base alerts in the window (no share needed).
    Returns (alerts, escalated_hosts) where alerts = base | (low & flow inside an escalation interval)."""
    src = np.asarray(src).astype(str)
    t = np.asarray(t, dtype="float64")
    base = np.asarray(base, bool)
    low = np.asarray(low, bool)
    out = base.copy()
    esc_hosts = set()
    ok = np.isfinite(t)
    bi = np.flatnonzero(base & ok)
    if not len(bi):
        return out, esc_hosts
    altv = np.zeros(len(src), bool) if alt is None else np.asarray(alt, bool)
    df = pd.DataFrame({"h": src[bi], "t": t[bi], "alt": altv[bi]}).sort_values(["h", "t"], kind="mergesort")
    cand = np.flatnonzero(low & ok & ~base)
    cdf = pd.DataFrame({"h": src[cand], "t": t[cand], "i": cand})
    cgroups = {h: g for h, g in cdf.groupby("h", sort=False)}
    if min_frac > 0:
        adf = pd.DataFrame({"h": src[ok], "t": t[ok]}).sort_values(["h", "t"], kind="mergesort")
        allt = {h: g["t"].to_numpy() for h, g in adf.groupby("h", sort=False)}
    for h, g in df.groupby("h", sort=False):
        ts = g["t"].to_numpy()
        n_in = np.arange(len(ts)) - np.searchsorted(ts, ts - window_s, side="right") + 1
        n_raw = n_in.copy()
        if min_frac > 0:
            at = allt[h]
            n_all = np.searchsorted(at, ts, side="right") - np.searchsorted(at, ts - window_s, side="right")
            n_in = np.where(n_in >= min_frac * n_all, n_in, 0)
        if k_alt is not None:
            n_in = np.where(g["alt"].to_numpy() & (n_raw >= k_alt), np.maximum(n_in, k), n_in)
        intervals, until = [], -np.inf
        for ti, n in zip(ts, n_in):
            if ti <= until:
                until = ti + hold_s
                intervals[-1][1] = until
            elif n >= k:
                until = ti + hold_s
                intervals.append([ti, until])
        if not intervals:
            continue
        esc_hosts.add(h)
        c = cgroups.get(h)
        if c is None:
            continue
        ct, ci = c["t"].to_numpy(), c["i"].to_numpy()
        for a, b in intervals:
            out[ci[(ct >= a) & (ct <= b)]] = True
    return out, esc_hosts
