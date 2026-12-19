"""CERT r4.2 v4: leakage-free features, held-out users AND later months (see protocol.json).

Every 2011 test row is scored by a model that never saw that user and never saw 2011. Never touches phase-4/models.
"""
import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "cert_r42_v1"
sys.path[:0] = [str(HERE), str(V1)]
import evaluate as v1  # noqa: E402  (same metric code as v1)
import features_v4 as f4  # noqa: E402

FPRS = (0.01, 0.001)
N_BOOT = 1000


def sup():
    return HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=40,
                                          l2_regularization=1.0, class_weight="balanced", early_stopping=False, random_state=42)


def folds(ud, seed):
    """5 user folds, stratified by scenario (0 = normal user). Returns the fold number of every row."""
    us = ud.groupby("user")["scenario"].max()
    f = pd.Series(0, index=us.index)
    for i, (_, b) in enumerate(StratifiedGroupKFold(5, shuffle=True, random_state=seed).split(us, us, us.index)):
        f.iloc[b] = i
    return ud["user"].map(f).to_numpy()


def cross_fit(X, y, fold, past, fitter, drop=None, keep_models=None):
    """Train on other users' 2010 rows, score the held-out users' rows of both years."""
    s = np.zeros(len(y))
    for i in range(5):
        tr = past & (fold != i) & (True if drop is None else ~drop)
        predict = fitter(X[tr], y[tr], keep_models)
        s[fold == i] = predict(X[fold == i])
    return s


def fit_sup(X, y, keep):
    m = sup().fit(X, y)
    if keep is not None:
        keep.append(m)
    return lambda Z: m.predict_proba(Z)[:, 1]


def fit_if(X, y, keep):
    med = np.nan_to_num(np.nanmedian(X, axis=0))
    fill = lambda Z: np.where(np.isnan(Z), med, Z)
    sc = StandardScaler().fit(fill(X[y == 0]))
    m = IsolationForest(n_estimators=300, max_samples=256, random_state=42, n_jobs=2).fit(sc.transform(fill(X[y == 0])))
    return lambda Z: -m.decision_function(sc.transform(fill(Z)))


def thresholds(s, y, past, fold, q):
    """Per fold: the score that q of the held-out users' normal 2010 rows exceed."""
    t = np.zeros(len(s))
    for i in range(5):
        t[fold == i] = np.quantile(s[(fold == i) & past & (y == 0)], 1 - q)
    return t


class Boot:
    """Per-user block bootstrap with weights, so each resample only needs a cumulative sum."""

    def __init__(self, users, seed=42):
        self.u, self.inv = np.unique(users, return_inverse=True)
        self.w = np.random.default_rng(seed).multinomial(len(self.u), np.ones(len(self.u)) / len(self.u), N_BOOT)

    def rank_stats(self, y, s):
        o = np.argsort(-s, kind="stable")
        ss, yo, inv = s[o], y[o], self.inv[o]
        end = np.r_[ss[1:] != ss[:-1], True]
        auc, ap = [], []
        for w in self.w:
            wr = w[inv].astype(float)
            tp, fp = np.cumsum(wr * yo)[end], np.cumsum(wr * (1 - yo))[end]
            if tp[-1] == 0:
                auc.append(np.nan), ap.append(np.nan)
                continue
            auc.append(np.trapz(np.r_[0, tp], np.r_[0, fp]) / tp[-1] / fp[-1])
            ap.append(np.sum(np.diff(np.r_[0, tp]) * tp / np.maximum(tp + fp, 1e-9)) / tp[-1])
        return np.array(auc), np.array(ap)

    def ratio(self, num, den):
        a = np.bincount(self.inv, num, len(self.u)) @ self.w.T
        b = np.bincount(self.inv, den, len(self.u)) @ self.w.T
        return a / np.where(b == 0, np.nan, b)


def ci(v):
    return [round(float(x), 4) for x in np.nanpercentile(v, [2.5, 97.5])]


def block(d, s, alerts, boot, weekly=False):
    """d: rows of the split. alerts: {fpr target: 0/1 array}."""
    y = d["malicious"].to_numpy()
    r = {"rows": len(y), "malicious": int(y.sum()), "insiders": int(d.loc[y == 1, "user"].nunique())}
    auc, ap = boot.rank_stats(y, s)
    m = v1.point_metrics(y, next(iter(alerts.values())), s)
    r.update(roc_auc=m["roc_auc"], roc_auc_ci=ci(auc), pr_auc=m["pr_auc"], pr_auc_ci=ci(ap))
    for q, a in alerts.items():
        m = v1.point_metrics(y, a, s)
        e = {k: m[k] for k in ("tp", "fp", "precision", "recall", "fpr")}
        e["recall_ci"] = ci(boot.ratio(a * y, y))
        e["precision_ci"] = ci(boot.ratio(a * y, a))
        e["fpr_ci"] = ci(boot.ratio(a * (1 - y), 1 - y))
        e["insiders_caught"] = {}
        for sc in (1, 2, 3):
            k = d[(d["scenario"] == sc) & (d["malicious"] == 1)].assign(a=a[((d["scenario"] == sc) & (y == 1)).to_numpy()])
            g = k.groupby("user")["a"].max()
            e["insiders_caught"][str(sc)] = f"{int(g.sum())}/{len(g)}"
        e["normal_users_with_false_alert"] = int(d.loc[(a == 1) & (d["scenario"] == 0).to_numpy(), "user"].nunique())
        if not weekly:
            e["alerts_per_day_per_1000_users"] = v1.operational(d, a)
        r[f"at_{q:.1%}_fpr_threshold"] = e
    return r


def unseen_scenario(ud, X, y, fold, past, te, say):
    """The model never trains on any user of scenario k. Scenario 3 insiders act partly through another person's account
    (FAW0032, FBA0348: malicious rows but not listed as insiders), so those two users count as scenario 3 here."""
    sc, res = ud["scenario"].to_numpy().copy(), {}
    sc[ud["user"].isin(ud.loc[(y == 1) & (sc == 0), "user"]).to_numpy()] = 3
    for k in (1, 2, 3):
        s = cross_fit(X, y, fold, past, fit_sup, drop=sc == k)
        rows = (sc == k) | (sc == 0)
        e = {}
        for name, m in (("test_2011", te & rows), ("2010", past & rows)):
            a = {q: (s >= thresholds(s, y, past, fold, q)).astype(int)[m] for q in FPRS}
            dd = ud[m].reset_index(drop=True)
            e[name] = block(dd, s[m], a, Boot(dd["user"].to_numpy()))
        res[str(k)] = e
        say("unseen scenario", k, {n: (round(v["roc_auc"], 3), round(v["pr_auc"], 3), v["at_1.0%_fpr_threshold"]["insiders_caught"][str(k)]) for n, v in e.items()})
    return res


def main():
    t0 = time.time()
    say = lambda *a: print(f"[{time.time() - t0:.0f}s]", *a, flush=True)
    sha = hashlib.sha256((HERE / "protocol.json").read_bytes()).hexdigest()
    assert sha == (HERE / "protocol.sha256").read_text().strip(), "protocol.json changed after freezing"
    bundle = v1.sha256(v1.BUNDLE)
    ud, Xd = f4.build(pd.read_pickle(V1 / "userdays.pkl"))
    X, y = Xd.to_numpy(), ud["malicious"].to_numpy()
    past, te = (ud["split"] != "test").to_numpy(), (ud["split"] == "test").to_numpy()
    say("features", X.shape)
    models, S = [], {}
    fold = folds(ud, 0)
    if "--only-unseen" in sys.argv:
        out = json.loads((HERE / "results.json").read_text())
        out["scenario_never_trained_on"] = unseen_scenario(ud, X, y, fold, past, te, say)
        (HERE / "results.json").write_text(json.dumps(out, indent=1, default=float))
        return
    S["SUP"] = cross_fit(X, y, fold, past, fit_sup, keep_models=models)
    joblib.dump({"fold_models": models, "features": list(Xd.columns), "note": "research only, CERT r4.2 synthetic data"},
                HERE / "cert_r42_v4_models.pkl", compress=3)
    say("SUP")
    S["IF"] = cross_fit(X, y, fold, past, fit_if)
    say("IF")
    old = ud.sort_values(["day", "user"]).copy()      # exactly as v1 builds its candidate model
    native = json.loads((V1 / "protocol.json").read_text(encoding="utf-8"))["features"]["cert_native"]
    old["login_hour"] = old["login_hour"].fillna(old.groupby("user")["login_hour"].transform("mean")).fillna(12)
    num = [c for c in v1.CONTRACT if c not in ("failed_logins", "db_queries", "is_weekend", "off_hours_flag")]
    feats = v1.CONTRACT + native + v1.add_baselines(old, num) + v1.add_baselines(old, native)
    S["V1_IF"] = pd.Series(v1.run_iforest(old, feats)["score"], index=old.index).reindex(ud.index).to_numpy()
    say("V1 reproduced, test AUC", round(roc_auc_score(y[te], S["V1_IF"][te]), 4))
    d = ud[te].reset_index(drop=True)
    boot = Boot(d["user"].to_numpy())
    out = {"protocol_sha256": sha, "n_features": X.shape[1], "v1_reproduced_test_auc": roc_auc_score(y[te], S["V1_IF"][te]),
           "test_user_day": {}, "past_2010_held_out_users": {}}
    for k in ("SUP", "IF"):
        al = {q: (S[k] >= thresholds(S[k], y, past, fold, q)).astype(int) for q in FPRS}
        out["test_user_day"][k] = block(d, S[k][te], {q: a[te] for q, a in al.items()}, boot)
        dp = ud[past].reset_index(drop=True)
        out["past_2010_held_out_users"][k] = block(dp, S[k][past], {q: a[past] for q, a in al.items()}, Boot(dp["user"].to_numpy()))
        say(k, json.dumps(out["test_user_day"][k]))
    # is it only "this is a USB person"? USB users alone, and each insider's malicious days against their own normal days
    usb = set(ud.loc[past & (ud["usb_connects"] > 0).to_numpy(), "user"])
    mu = d["user"].isin(usb).to_numpy()
    own = {k: [roc_auc_score(g["malicious"], S[k][te][g.index]) for _, g in d.groupby("user") if g["malicious"].nunique() == 2]
           for k in S}
    out["harder_checks_test"] = {
        "users_with_usb_in_2010_only_auc": {k: roc_auc_score(d["malicious"][mu], S[k][te][mu]) for k in S},
        "own_malicious_vs_own_normal_days_auc": {k: {"insiders": len(v), "mean": np.mean(v), "min": np.min(v)} for k, v in own.items()}}
    say("harder", json.dumps(out["harder_checks_test"], default=float))
    a_new, _ = boot.rank_stats(y[te], S["SUP"][te])
    a_if, _ = boot.rank_stats(y[te], S["IF"][te])
    a_old, _ = boot.rank_stats(y[te], S["V1_IF"][te])
    out["paired_auc_difference_vs_v1"] = {"SUP": ci(a_new - a_old), "IF": ci(a_if - a_old)}
    say("paired", out["paired_auc_difference_vs_v1"])
    # user-week: highest day score of the week
    wk = ud.assign(week=ud["day"] - pd.to_timedelta(ud["day"].dt.dayofweek, unit="D"), s=S["SUP"], fold=fold, past=past)
    w = wk.groupby(["user", "week", "past"], as_index=False).agg(malicious=("malicious", "max"), scenario=("scenario", "max"),
                                                                 s=("s", "max"), fold=("fold", "first"))
    wp, wy, ws, wf = w["past"].to_numpy(), w["malicious"].to_numpy(), w["s"].to_numpy(), w["fold"].to_numpy()
    al = {q: (ws >= thresholds(ws, wy, wp, wf, q)).astype(int)[~wp] for q in FPRS}
    dw = w[~wp].reset_index(drop=True)
    out["test_user_week_SUP"] = block(dw, ws[~wp], al, Boot(dw["user"].to_numpy()), weekly=True)
    say("week", json.dumps(out["test_user_week_SUP"]))
    out["scenario_never_trained_on"] = unseen_scenario(ud, X, y, fold, past, te, say)
    out["other_user_splits_SUP_test"] = []
    for seed in (1, 2):
        f = folds(ud, seed)
        s = cross_fit(X, y, f, past, fit_sup)
        a = {q: (s >= thresholds(s, y, past, f, q)).astype(int)[te] for q in FPRS}
        r = block(d, s[te], a, boot)
        out["other_user_splits_SUP_test"].append({"seed": seed, **r})
        say("seed", seed, round(r["roc_auc"], 4), round(r["pr_auc"], 4))
    assert v1.sha256(v1.BUNDLE) == bundle == v1.BUNDLE_SHA, "frozen Phase 4 bundle changed"
    out["frozen_bundle_unchanged"] = True
    out["seconds"] = round(time.time() - t0, 1)
    (HERE / "results.json").write_text(json.dumps(out, indent=1, default=float))
    say("done")


if __name__ == "__main__":
    main()
