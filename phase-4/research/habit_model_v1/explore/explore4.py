"""both releases together, users in 4 folds: gate and budget; plus the best single number as the simple competitor; plus leave-one-release-out with the gate"""
import pickle, numpy as np, habit as H, io, contextlib, time
from explore import show
from explore3 import S, chance, days, limit, mk
from concurrent.futures import ProcessPoolExecutor
A = [i for i, a in enumerate(H.NAMES) if a not in ("history", "usb_user_days")]
def prep(r):
    x, (f, u, d, y), new = r; us = set(np.unique(u[f[:, 21] > 0]).tolist()); x.usb = [n for i, n in enumerate(x.rel.names) if n not in x.ins and i in us]
    pos = (y == 1) & np.isin(u, [i for i, n in enumerate(x.rel.names) if n in x.ins and x.ins[n]["scenario"] == 2]); base = (y == 0) & (f[:, 20] >= 30); return x, f, u, d, pos, base, new
def fit(parts, gate):
    X, P, W = [], [], []
    for f, pos, base, g in parts:
        pos = pos & g if gate else pos; base = base & g if gate else base
        tr = pos | (base & (np.random.default_rng(0).random(len(pos)) < (1 if gate else .4))); X.append(f[tr][:, A]); P.append(pos[tr]); W.append(np.where(pos[tr], base.sum() / max(pos.sum(), 1) / 20, 1.))
    return mk("small").fit(np.vstack(X), np.concatenate(P), sample_weight=np.concatenate(W))
def run(c):
    mode, gate = c; R = pickle.load(open("/tmp/tables.pkl", "rb")); T = [prep(R[a]) for a in ("r4.2", "r5.2")]; o = io.StringIO()
    G = [t[1][:, {None: 20, "day": 2, "week": 3}[gate]] > 0 for t in T]; sc = [np.full(len(t[2]), -99.) for t in T]
    F = [np.random.default_rng(1).integers(0, 4, t[2].max() + 1)[t[2]] for t in T]
    if mode == "model":
        for k in range(4):
            m = fit([(t[1][f != k], t[4][f != k], t[5][f != k], g[f != k]) for t, f, g in zip(T, F, G)], gate)
            for t, f, s in zip(T, F, sc): s[f == k] = m.decision_function(t[1][f == k][:, A])
    else: sc = [t[1][:, H.NAMES.index(mode)].astype(float) for t in T]
    U = np.concatenate([T[0][2], T[1][2] + 10**6]); D = np.concatenate([t[3] for t in T]); g = np.concatenate(G); b = np.concatenate([t[5] for t in T]); Z = np.concatenate(sc)
    with contextlib.redirect_stdout(o):
        for q in (.001, .0015):
            base = b & g; thr = limit(U, D, Z, base, q * b.sum() / base.sum())
            for t, s, gg, name in zip(T, sc, G, ("r4.2", "r5.2")):
                x = t[0]; h = days(x, t[2], t[3], (t[1][:, 20] >= 30) & gg & (s > thr)); m = S.merge(x.live, t[6], h)
                show(f"{mode} gate={gate} q{q} {name}", x, h); show("    with rules", x, m); print("    chance sc2", round(chance(x, h, 2), 3), round(chance(x, m, 2), 3))
    return o.getvalue()
if __name__ == "__main__":
    t = time.time()
    with ProcessPoolExecutor(4) as ex:
        for s in ex.map(run, [("model", None), ("model", "day"), ("model", "week"), ("usb_30", "day"), ("usb_7", "day")]): print(s, flush=True)
    print(time.time() - t)
