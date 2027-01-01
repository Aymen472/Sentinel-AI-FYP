"""Habit model, rule 2.9: each account's USB day is compared with that account's OWN past, by a small frozen tree model.

Input: Windows sign-ins / sign-outs (4624, 4647) and USB plug-ins (6416). No web, mail or file log, no GPU.
Each number in NAMES says how surprising the day is for this account given its earlier days only (the log of how rare the hour, the PC,
the number of plug-ins in 1, 7 and 30 days is). 80 small trees learnt on CERT r4.2 + r5.2 turn them into one score.
Only days with a USB plug-in are judged, after RECORD days of records, one alert per COOL days.
Trees, limit and definitions were frozen in phase-4/research/habit_model_v1 before the check on other releases.
"""
from __future__ import annotations

import json
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import nbinom

RULES_VERSION = "live-rules-2.9"
LOGON, LOGOFF, CONNECT = 0, 1, 2
RECORD, COOL, RISK = 30, 30, 60.0
NAMES = ["hour", "usb_hour", "usb_count", "usb_7", "usb_30", "new_pc", "pc", "foreign", "usb_foreign", "usb_new_pc", "sessions", "weekend", "hour_7", "hour_30", "usb_hour_30",
         "foreign_30", "foreign_before", "new_30", "pc_30", "usb_past", "history", "usb_user_days"]
USED = [i for i, n in enumerate(NAMES) if n not in ("history", "usb_user_days")]
MODEL = Path(__file__).resolve().parents[1] / "config" / "habit_model.json"


def tail(c, past, n, a=.3, b=10.):  # -log P(X >= c), gamma-poisson learnt on the account's n earlier days
    return np.where(c > 0, -nbinom.logsf(np.maximum(c, 1) - 1, a + past, (b + n) / (b + n + 1)), 0.)


def features(user, days, hr, pc, k, logons, monday):
    """One account's events (day number, local hour, PC, kind) in any order -> active days, one row of NAMES per active day.
    logons[pc][account] = sorted sign-in days; monday = any day number that was a Monday."""
    days, hr, pc, k = (np.asarray(v, dtype=int) for v in (days, hr, pc, k))
    act = np.unique(days); day = np.searchsorted(act, days); N = len(act)
    f = np.zeros((N, len(NAMES))); ix = {a: i for i, a in enumerate(NAMES)}
    def hours(m):
        t = np.zeros((N, 24)); t[day[m], hr[m]] = 1
        before = np.vstack([np.zeros(24), np.cumsum(t, 0)[:-1]])
        sm = before + .5 * np.roll(before, 1, 1) + .5 * np.roll(before, -1, 1)
        q = (sm + .5) / (np.cumsum(t.any(1))[:, None] - t.any(1)[:, None] + 5)
        return np.where(t > 0, -np.log(np.minimum(q, 1)), 0).max(1)
    usb = np.bincount(day[k == CONNECT], minlength=N); lg = np.bincount(day[k == LOGON], minlength=N)
    f[:, 0] = hours(np.ones(len(k), bool)); f[:, 1] = hours(k == CONNECT)
    past = lambda c: np.r_[0, np.cumsum(c)[:-1]]; idx = np.arange(N)
    f[:, 2] = tail(usb, past(usb), idx)
    lo = {w: np.searchsorted(act, act - w + 1) for w in (7, 30)}
    def roll(v, w, lag=0): c = np.r_[0, np.cumsum(v)]; return c[idx + 1] - c[lo[w]]
    for w, j in ((7, 3), (30, 4)):
        c = np.r_[0, np.cumsum(usb)]; L = idx + 1 - lo[w]; pa, pn = c[lo[w]], lo[w]
        a = .3 + pa; rate = (10. + pn) / (10. + pn + L); got = roll(usb, w)
        f[:, j] = np.where(got > 0, -nbinom.logsf(np.maximum(got, 1) - 1, a, rate), 0)
    mL = np.isin(k, (LOGON, CONNECT)); seen = {}; pairs = defaultdict(lambda: [0, 0])
    for d, p, kk in zip(day[mL].tolist(), pc[mL].tolist(), k[mL].tolist()): pairs[(d, p)][kk == CONNECT] += 1
    fv = np.zeros(N)
    for (d, p), (_, u) in sorted(pairs.items()):
        own = seen.get(p, 0); dd = int(act[d]); main = 0
        if own == 0 or own < 20:
            main = max((bisect_left(v, dd) for a_, v in logons.get(p, {}).items() if a_ != user), default=0)
        foreign = main >= 20 and main > own
        sur = -np.log((own + .5) / (d + 5)); f[d, 6] = max(f[d, 6], sur)
        f[d, 5] += own == 0; f[d, 7] += foreign
        if u: f[d, 8] += foreign; f[d, 9] += own == 0
        if foreign and own == 0: fv[d] += 1
        seen[p] = own + 1
    f[:, 10] = tail(lg, past(lg), idx)
    we = ((act - monday) % 7 >= 5).astype(float); f[:, 11] = np.where(we > 0, -np.log((past(we) + .5) / (idx + 5)), 0)
    f[:, 12] = roll(np.maximum(f[:, 0] - 2, 0), 7); f[:, 13] = roll(np.maximum(f[:, 0] - 2, 0), 30); f[:, 14] = roll(np.maximum(f[:, 1] - 2, 0), 30)
    f[:, 15] = roll(fv, 30); c = np.r_[0, np.cumsum(fv)]; f[:, 16] = c[lo[30]] - c[np.searchsorted(act, act - 119)]
    f[:, 17] = roll(f[:, 5], 30); f[:, 18] = roll(np.maximum(f[:, 6] - 3, 0), 30)
    f[:, 19] = past(usb) / (idx + 1); f[:, 20] = act - act[0]; f[:, 21] = past(usb > 0)
    return act, f.astype(np.float32)


def load(path=MODEL):
    return json.loads(Path(path).read_text())


def decision(model, f):
    """sum of the trees; each tree = nodes [feature, threshold, left, right] or [value]. The model never meets a missing value."""
    f = np.asarray(f, dtype=float); out = np.full(len(f), model["base"])
    for tree in model["trees"]:
        todo = [(0, np.arange(len(f)))]
        while todo:
            i, rows = todo.pop(); node = tree[i]
            if len(node) == 1: out[rows] += node[0]; continue
            left = f[rows, node[0]] <= node[1]
            todo += [(node[2], rows[left]), (node[3], rows[~left])]
    return out


def alert_days(model, act, f):
    """active days that raise an alert, oldest first"""
    gate = (f[:, NAMES.index("usb_count")] > 0) & (act - act[0] >= RECORD); hit = np.flatnonzero(gate)
    hit = hit[decision(model, f[hit]) > model["limit"]] if len(hit) else hit
    out = []
    for i in hit.tolist():
        if not out or act[i] - act[out[-1]] >= COOL: out.append(i)
    return out
