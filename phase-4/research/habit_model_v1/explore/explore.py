import time, sys, numpy as np, habit as H, pickle
from concurrent.futures import ProcessPoolExecutor
from sklearn.ensemble import HistGradientBoostingClassifier as G
def load(r):
    x, *t = H.table(r)
    new = {n: H.P.P.alert_days(v, x.first[n]) for n, v in H.P.P.first_visits(x.rel.logons).items()}
    from types import SimpleNamespace as N
    live = {k: set(v) for k, v in x.live.items()}
    return N(rel=N(rows={n: 0 for n in x.rel.rows}, names=x.rel.names, active=x.rel.active, first=x.rel.first, last=x.rel.last), ins=x.ins, bad=x.bad, live=live, first=x.first), t, {k: list(v) for k, v in new.items()}
def cool(hits, c=14):
    o = {}
    for n, ds in hits.items():
        k = []
        for d in sorted(ds):
            if not k or d - k[-1] >= c: k.append(d)
        o[n] = k
    return o
def days(x, U, D, sc, thr, hist):
    h = {}
    for u, d in zip(U[m := (sc > thr) & hist].tolist(), D[m].tolist()): h.setdefault(x.rel.names[u], []).append(d)
    return cool(h)
def show(tag, x, h):
    q = H.S.score(x.rel, x.ins, x.bad, h); b = q["by_scenario"]
    print(f"{tag:38s} {sum(v['caught'] for v in b.values())}/{len(x.ins)} fa {100*q['false_alarm_rate']:.3f}% flagged {q['normal_users_with_an_alarm']/q['normal_users']:.3f}", {s: f"{v['caught']}/{v['insiders']}" for s, v in b.items()}, flush=True)
if __name__ == "__main__":
    t0 = time.time()
    if not H.Path("/tmp/tables.pkl").exists():
        with ProcessPoolExecutor(2) as ex: R = dict(zip(("r4.2", "r5.2"), ex.map(load, ("r4.2", "r5.2"))))
        pickle.dump(R, open("/tmp/tables.pkl", "wb"))
    R = pickle.load(open("/tmp/tables.pkl", "rb")); print("features", time.time() - t0)
    for a, b in (("r4.2", "r5.2"), ("r5.2", "r4.2")):
        x, (F, U, D, Y), new = R[b]; _, (f, u, d, y), _ = R[a]; print("train", a, "test", b, F.shape)
        both = H.S.merge(x.live, new); show("live 2.5", x, cool(x.live)); show("2.5+2.8", x, cool(both))
        hist = F[:, 20] >= 30
        # unsupervised: sum of robustly scaled surprises
        sig = [0, 1, 2, 3, 4, 6, 7, 8, 9, 11, 13, 14, 15]
        rk = lambda Z, ref: sum(-np.log10(1 - np.searchsorted(np.sort(ref[:, j]), Z[:, j], "left") / (len(ref) + 1)) for j in sig)
        s1 = rk(F, f[y == 0])
        ok = (y == 1) | ((y == 0) & (np.random.default_rng(0).random(len(y)) < .4)); w = np.where(y == 1, (y == 0).sum() / (y == 1).sum() / 20, 1.)[ok]
        g = G(max_iter=200, learning_rate=.06, max_leaf_nodes=15, min_samples_leaf=40, l2_regularization=5, random_state=0).fit(f[ok], y[ok], sample_weight=w)
        s2 = g.decision_function(F)
        for nm, sc in (("habit unsupervised", s1), ("habit learned", s2)):
            for q in (.002, .003, .005):
                # choose threshold so that alert-days after cooldown match q on test normals (equal-alarm comparison, design only)
                lo, hi = np.quantile(sc, .9), sc.max()
                for _ in range(14):
                    mid = (lo + hi) / 2; r = H.S.score(x.rel, x.ins, x.bad, days(x, U, D, sc, mid, hist))["false_alarm_rate"]
                    lo, hi = (mid, hi) if r > q else (lo, mid)
                h = days(x, U, D, sc, hi, hist); show(f"{nm} @{q}", x, h)
                if q == .002: show("   + 2.5+2.8", x, cool(H.S.merge(both, h)))
    print(time.time() - t0)
