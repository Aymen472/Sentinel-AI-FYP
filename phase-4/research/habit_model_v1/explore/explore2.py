import pickle, numpy as np, habit as H, time
from explore import show
from sklearn.ensemble import HistGradientBoostingClassifier as G
from sklearn.linear_model import LogisticRegression
from concurrent.futures import ThreadPoolExecutor
R = pickle.load(open("/tmp/tables.pkl", "rb")); S = H.S
def days(x, U, D, m):
    h = {}
    for u, d in zip(U[m].tolist(), D[m].tolist()): h.setdefault(x.rel.names[u], []).append(d)
    return h
def chance(x, h, s, usb_users):
    """share of normal USB users with an alert inside an insider's window, averaged over windows"""
    ws = [(v["first"], v["last"]) for v in x.ins.values() if v["scenario"] == s]
    return np.mean([np.mean([any(a <= d <= b for d in h.get(n, ())) for n in usb_users]) for a, b in ws])
def fit(a, keep, only=None):
    x, (f, u, d, y), _ = R[a]; pos = y == 1
    if only: pos &= np.isin(u, [i for i, n in enumerate(x.rel.names) if n in x.ins and x.ins[n]["scenario"] in only])
    ok = pos | ((y == 0) & (np.random.default_rng(0).random(len(y)) < .4) & (f[:, 20] >= 30))
    w = np.where(pos, (y == 0).sum() / pos.sum() / 20, 1.)[ok]
    return G(max_iter=150, learning_rate=.06, max_leaf_nodes=15, min_samples_leaf=40, l2_regularization=5, random_state=0).fit(f[ok][:, keep], pos[ok], sample_weight=w)
def job(c):
    a, b, name, keep, only, q = c; g = fit(a, keep, only); x0, (f0, u0, d0, y0), _ = R[a]; x, (F, U, D, Y), new = R[b]
    both = S.merge(x.live, new); hist = F[:, 20] >= 30
    thr = np.quantile(g.decision_function(f0[(y0 == 0)][:, keep]), 1 - q)     # limit from the TRAINING release only
    sc = g.decision_function(F[:, keep]); h = days(x, U, D, (sc > thr) & hist); return c, h, S.merge(both, h)
A = list(range(22)); noforeign = [i for i in A if H.NAMES[i] not in ("history", "usb_user_days")]; usb = [i for i in A if H.NAMES[i].startswith("usb") or H.NAMES[i].startswith("hour")]
C = [(a, b, n, k, o, q) for a, b in (("r4.2", "r5.2"), ("r5.2", "r4.2")) for n, k, o, q in (("all", A, None, .002), ("no history", noforeign, None, .002), ("usb+hour", usb, None, .002), ("sc2 only", noforeign, (2,), .001), ("sc2 only", noforeign, (2,), .002))]
t = time.time(); last = None
with ThreadPoolExecutor(2) as ex:
    for c, h, m in ex.map(job, C):
        x, (F, U, D, Y), new = R[c[1]]; uu = [n for i, n in enumerate(x.rel.names) if n not in x.ins and i in set(np.unique(U[F[:, 21] > 0]).tolist())] if c[1] != last else uu
        if c[1] != last: print("== test", c[1]); show("live", x, x.live); show("2.5+2.8", x, S.merge(x.live, new)); print("  live chance sc2", round(chance(x, x.live, 2, uu), 3)); last = c[1]
        show(f"{c[2]} q{c[5]}", x, h); show("    + 2.5+2.8", x, m); print("    chance sc2 alone/with", round(chance(x, h, 2, uu), 3), round(chance(x, m, 2, uu), 3))
print(time.time() - t)
