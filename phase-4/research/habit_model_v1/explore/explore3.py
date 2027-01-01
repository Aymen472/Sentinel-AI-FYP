import pickle, sys, numpy as np, habit as H, time
from explore import show, cool
from sklearn.ensemble import HistGradientBoostingClassifier as G
from sklearn.linear_model import LogisticRegression
from concurrent.futures import ProcessPoolExecutor
S = H.S; COOL = 30
def chance(x, h, s):
    ws = [(v["first"], v["last"]) for v in x.ins.values() if v["scenario"] == s]
    return np.mean([np.mean([any(a <= d <= b for d in h.get(n, ())) for n in x.usb]) for a, b in ws])
def days(x, U, D, m):
    h = {}
    for u, d in zip(U[m].tolist(), D[m].tolist()): h.setdefault(x.rel.names[u], []).append(d)
    return cool(h, COOL)
def count(U, D, m):   # alerts after one-per-30-days
    n, lu, ld = 0, -1, -99
    for u, d in zip(U[m].tolist(), D[m].tolist()):
        if u != lu or d - ld >= COOL: n += 1; lu, ld = u, d
    return n
def limit(U, D, sc, base, q):
    N = base.sum(); v = np.sort(sc[base]); lo, hi = len(v) * 9 // 10, len(v) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if count(U, D, base & (sc > v[mid])) > q * N: lo = mid + 1
        else: hi = mid
    return v[hi]
def mk(kind):
    if kind == "trees": return G(max_iter=150, learning_rate=.06, max_leaf_nodes=15, min_samples_leaf=40, l2_regularization=5, random_state=0)
    return G(max_iter=80, learning_rate=.08, max_leaf_nodes=6, min_samples_leaf=300, l2_regularization=20, random_state=0)
def run(c):
    a, b, kind, keep, only = c; R = pickle.load(open("/tmp/tables.pkl", "rb")); x0, (f, u, d, y), _ = R[a]; x, (F, U, D, Y), new = R[b]
    ok_u = [i for i, n in enumerate(x0.rel.names) if n in x0.ins and (only is None or x0.ins[n]["scenario"] in only)]
    pos = (y == 1) & np.isin(u, ok_u); base = (y == 0) & (f[:, 20] >= 30); tr = pos | (base & (np.random.default_rng(0).random(len(y)) < .4))
    w = np.where(pos, base.sum() / pos.sum() / 20, 1.); fold = np.random.default_rng(1).integers(0, 3, u.max() + 1)[u]; oof = np.full(len(y), -99.)
    for k in range(3):
        m = tr & (fold != k); oof[fold == k] = mk(kind).fit(f[m][:, keep], pos[m], sample_weight=w[m]).decision_function(f[fold == k][:, keep])
    sc = mk(kind).fit(f[tr][:, keep], pos[tr], sample_weight=w[tr]).decision_function(F[:, keep]); h = F[:, 20] >= 30
    us = set(np.unique(U[F[:, 21] > 0]).tolist()); x.usb = [n for i, n in enumerate(x.rel.names) if n not in x.ins and i in us]
    import io, contextlib; o = io.StringIO(); rules = S.merge(x.live, new)
    with contextlib.redirect_stdout(o):
        for q in (.0005, .001, .002):
            hh = days(x, U, D, h & (sc > limit(u, d, oof, base, q))); m = S.merge(rules, hh)
            show(f"{b} {kind} {len(keep)}f sc{only} q{q}", x, hh); show("    with rules", x, m); print("    chance sc2 alone/with", round(chance(x, hh, 2), 3), round(chance(x, m, 2), 3))
    return o.getvalue()
if __name__ == "__main__":
    t = time.time(); n = H.NAMES; A = [i for i, a in enumerate(n) if a not in ("history", "usb_user_days")]; U_ = [i for i, a in enumerate(n) if a in ("usb_hour", "usb_count", "usb_7", "usb_30", "usb_hour_30", "usb_past", "hour", "hour_30")]
    C = [(a, b, k, f, o) for a, b in (("r4.2", "r5.2"), ("r5.2", "r4.2")) for k, f, o in (("trees", A, None), ("trees", A, (2,)), ("small", A, (2,)), ("small", U_, (2,)))]
    with ProcessPoolExecutor(4) as ex:
        for s in ex.map(run, C): print(s, flush=True)
    print(time.time() - t)
