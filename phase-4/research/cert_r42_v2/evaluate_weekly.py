"""CERT r4.2 v2: user-week aggregation + sequence features (protocol.json, frozen; sha256 in protocol.sha256).

Reads v1's userdays.pkl read-only. Writes results.json here. Never touches phase-4/models or v1 files.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "cert_r42_v1"
sys.path.insert(0, str(V1))
from evaluate import bootstrap, point_metrics  # noqa: E402  (same metric code as v1)

PROTO = HERE / "protocol.json"
SEED, MIN_STD = 42, 0.25


def weekly_table(ud: pd.DataFrame, proto: Dict[str, Any]) -> tuple[pd.DataFrame, List[str]]:
    sums = proto["features"]["weekly_sums"]
    ud = ud.copy()
    ud["week"] = ud["day"] - pd.to_timedelta(ud["day"].dt.dayofweek, unit="D")
    ud["usb_days"] = (ud["usb_connects"] > 0).astype(int)
    ud["after_hours_file_days"] = (ud["after_hours_file_copies"] > 0).astype(int)
    ud["job_site_days"] = (ud["http_visits_job_sites"] > 0).astype(int)
    ud["cloud_leak_days"] = (ud["http_visits_cloud_storage_or_leak_sites"] > 0).astype(int)
    ud["active_days"] = 1
    agg = {c: "sum" for c in sums + ["usb_days", "after_hours_file_days", "job_site_days", "cloud_leak_days", "active_days"]}
    agg.update({"distinct_systems_accessed": "max", "malicious": "max", "scenario": "max", "role": "first"})
    wk = ud.groupby(["user", "week", "split"], sort=False).agg(agg).reset_index()
    wk = wk.rename(columns={"distinct_systems_accessed": "max_distinct_pcs"})
    base = sums + ["usb_days", "after_hours_file_days", "job_site_days", "cloud_leak_days", "active_days", "max_distinct_pcs"]
    wk = wk.sort_values(["user", "week", "split"]).reset_index(drop=True)
    feats = list(base)
    g = wk.groupby("user")
    for n in (2, 4):
        for c in base:
            prev = g[c].transform(lambda s: s.shift(1).rolling(n, min_periods=1).mean()).fillna(wk[c])
            wk[f"{c}_d{n}w"] = wk[c] - prev
            feats.append(f"{c}_d{n}w")
    fit = wk[(wk["split"] == "train") & (wk["malicious"] == 0)]
    for c in base:
        gm, gs = fit[c].mean(), max(fit[c].std(ddof=0), MIN_STD)
        us, rs = fit.groupby("user")[c].agg(["mean", "std"]), fit.groupby("role")[c].agg(["mean", "std"])
        wk[f"{c}_user_z"] = ((wk[c] - wk["user"].map(us["mean"]).fillna(gm)) /
                             wk["user"].map(us["std"]).fillna(gs).clip(lower=MIN_STD)).clip(-10, 20)
        wk[f"{c}_role_z"] = ((wk[c] - wk["role"].map(rs["mean"]).fillna(gm)) /
                             wk["role"].map(rs["std"]).fillna(gs).clip(lower=MIN_STD)).clip(-10, 20)
        feats += [f"{c}_user_z", f"{c}_role_z"]
    return wk, feats


def per_scenario(d: pd.DataFrame, alert: np.ndarray) -> Dict[str, Any]:
    d = d.assign(alert=alert)
    out = {}
    for sc in (1, 2, 3):
        ins = d[(d["scenario"] == sc) & (d["malicious"] == 1)]
        det, delays = 0, []
        for u, grp in ins.groupby("user"):
            hit = grp[grp["alert"] == 1]
            if len(hit):
                det += 1
                delays.append(int((hit["week"].min() - grp["week"].min()).days // 7))
        out[str(sc)] = {"insiders_in_split": int(ins["user"].nunique()), "detected": det,
                        "median_weeks_to_first_alert": float(np.median(delays)) if delays else None}
    return out


def block(wk: pd.DataFrame, score: np.ndarray, alert: np.ndarray, split: str) -> Dict[str, Any]:
    m = (wk["split"] == split).to_numpy()
    d = wk[m]
    r = point_metrics(d["malicious"].to_numpy(), alert[m], score[m])
    r["per_scenario"] = per_scenario(d, alert[m])
    r["alerts_per_1000_users_per_week"] = round(float(alert[m].sum()) / d["week"].nunique() / d["user"].nunique() * 1000, 2)
    r["rows"] = int(m.sum())
    r["malicious_rows"] = int(d["malicious"].sum())
    if split == "test":
        r["ci95_user_bootstrap"] = bootstrap(d, alert[m], score[m])
    return r


def main() -> None:
    t0 = time.time()
    sha = hashlib.sha256(PROTO.read_bytes()).hexdigest()
    assert sha == (HERE / "protocol.sha256").read_text().strip(), "protocol.json changed after freezing"
    proto = json.loads(PROTO.read_text(encoding="utf-8"))
    ud = pd.read_pickle(V1 / "userdays.pkl")
    wk, feats = weekly_table(ud, proto)
    print("weekly rows", len(wk), "features", len(feats), round(time.time() - t0), "s", flush=True)
    tr = wk[(wk["split"] == "train") & (wk["malicious"] == 0)]
    sc = StandardScaler().fit(tr[feats].to_numpy(float))
    model = IsolationForest(n_estimators=300, max_samples=256, random_state=SEED, n_jobs=-1)
    model.fit(sc.transform(tr[feats].to_numpy(float)))
    score = -model.decision_function(sc.transform(wk[feats].to_numpy(float)))
    val = (wk["split"] == "validation").to_numpy()
    y = wk["malicious"].to_numpy()
    thr = float(np.quantile(score[val & (y == 0)], 0.99))
    cand = np.quantile(score[val], np.linspace(0.80, 0.9999, 400))
    f1s = [point_metrics(y[val], (score[val] >= t).astype(int), score[val])["f1"] for t in cand]
    thr_f1 = float(cand[int(np.argmax(f1s))])
    alert = (score >= thr).astype(int)
    te = (wk["split"] == "test").to_numpy()
    v1 = json.loads((V1 / "results.json").read_text(encoding="utf-8"))
    out = {
        "protocol_sha256": sha, "weekly_rows": int(len(wk)), "n_features": len(feats),
        "threshold_primary_val_fpr_1pct": thr,
        "validation": block(wk, score, alert, "validation"),
        "test": block(wk, score, alert, "test"),
        "secondary_f1_opt_threshold": {"threshold": thr_f1,
                                       "test": point_metrics(y[te], (score[te] >= thr_f1).astype(int), score[te])},
        "v1_user_day_A_ii_test_for_context": {k: v1["A_ii_candidate"]["test"].get(k) for k in
                                              ("roc_auc", "pr_auc", "precision", "recall", "fpr", "per_scenario")},
        "seconds": round(time.time() - t0, 1),
    }
    (HERE / "results.json").write_text(json.dumps(out, indent=1, default=float), encoding="utf-8")
    t = out["test"]
    print({m: round(t.get(m, 0), 4) for m in ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc")})
    print("CI", t["ci95_user_bootstrap"]); print("scenario", t["per_scenario"]); print("val scenario", out["validation"]["per_scenario"])


if __name__ == "__main__":
    main()
