"""Habit model: how surprising is each account's day against its OWN past, from Windows sign-ins (4624/4634) and USB plug-ins only.
Every number of a day uses earlier days only. No web, mail or file log."""
import importlib.util, sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np
from bisect import bisect_left
from scipy.stats import nbinom
HERE = Path(__file__).resolve().parent
s = importlib.util.spec_from_file_location("pc_study", HERE.parent / "pc_visits_v1" / "study.py"); P = importlib.util.module_from_spec(s); s.loader.exec_module(P)
E, S = P.E, P.S
LOGON, CONNECT, LOGOFF = S.E.LOGON, S.E.CONNECT, S.E.LOGOFF
NAMES = ["hour", "usb_hour", "usb_count", "usb_7", "usb_30", "new_pc", "pc", "foreign", "usb_foreign", "usb_new_pc", "sessions", "weekend", "hour_7", "hour_30", "usb_hour_30",
         "foreign_30", "foreign_before", "new_30", "pc_30", "usb_past", "history", "usb_user_days"]


def tail(c, past, n, a=.3, b=10.):  # -log P(X >= c), gamma-poisson learnt on the account's n earlier days
    return np.where(c > 0, -nbinom.logsf(np.maximum(c, 1) - 1, a + past, (b + n) / (b + n + 1)), 0.)


def user_days(x, n):
    r = x.rel; sl = r.rows[n]; act = r.active[n]; k = r.kind[sl]; day = np.searchsorted(act, r.day[sl]); hr = r.hour[sl].astype(int); pc = r.pc[sl]; N = len(act)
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
            main = max((bisect_left(v, dd) for a_, v in r.logons.get(p, {}).items() if a_ != n), default=0)
        foreign = main >= 20 and main > own
        sur = -np.log((own + .5) / (d + 5)); f[d, 6] = max(f[d, 6], sur)
        f[d, 5] += own == 0; f[d, 7] += foreign
        if u: f[d, 8] += foreign; f[d, 9] += own == 0
        if foreign and own == 0: fv[d] += 1
        seen[p] = own + 1
    f[:, 10] = tail(lg, past(lg), idx)
    we = ((act + int((S.E.T0.date().weekday()))) % 7 >= 5).astype(float); f[:, 11] = np.where(we > 0, -np.log((past(we) + .5) / (idx + 5)), 0)
    f[:, 12] = roll(np.maximum(f[:, 0] - 2, 0), 7); f[:, 13] = roll(np.maximum(f[:, 0] - 2, 0), 30); f[:, 14] = roll(np.maximum(f[:, 1] - 2, 0), 30)
    f[:, 15] = roll(fv, 30); c = np.r_[0, np.cumsum(fv)]; f[:, 16] = c[lo[30]] - c[np.searchsorted(act, act - 119)]
    f[:, 17] = roll(f[:, 5], 30); f[:, 18] = roll(np.maximum(f[:, 6] - 3, 0), 30)
    f[:, 19] = past(usb) / (idx + 1); f[:, 20] = act - act[0]; f[:, 21] = past(usb > 0)
    return f.astype(np.float32)


def table(release):
    """rows of every user-day; label 1 = inside an insider's window with a malicious row, -1 = other day of an insider"""
    x = E.Data(release); F, U, D, Y = [], [], [], []
    for i, n in enumerate(x.rel.names):
        f = user_days(x, n); act = x.rel.active[n]; F.append(f); U.append(np.full(len(act), i)); D.append(act)
        if n in x.ins: y = np.array([1 if (n, d) in x.bad else -1 for d in act.tolist()])
        else: y = np.array([-1 if (n, d) in x.bad else 0 for d in act.tolist()])
        Y.append(y)
    return x, np.vstack(F), np.concatenate(U), np.concatenate(D), np.concatenate(Y)
