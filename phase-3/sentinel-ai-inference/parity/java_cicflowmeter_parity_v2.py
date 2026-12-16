"""Parity v2: official Java CICFlowMeter (Docker, commit 98a5eba) vs the ORIGINAL CICIDS2017 training rows, same packets.

Research only (read-only on every model). Input:
  * Java CSV made offline from the official Friday-WorkingHours.pcap (MD5-verified) -> parity/java_cfm_out_friday/
  * reference = the Friday rows of data/cicids_dev.csv (original CICIDS2017 extraction = the v4 training contract)
Steps:
  1. Flow matching: Flow ID + flow-start minute (original local ADT 12-hour clock -> UTC, as in the L6 study), +/-1 min,
     one-to-one, closest duration/fwd-packet count wins. Reverse-direction Flow IDs are tried for unmatched rows and counted.
  2. Per-feature agreement on matched flows for all 79 features: exact / within 1% (or 1e-6 abs) / differs,
     and "matches" when >= 95% of pairs agree (same rule as L6 and v1).
  3. Frozen v4 hybrid, read-only: score the original rows and the matched Java rows; prediction agreement %, recall/FPR
     against the original labels. Batch scoring reproduces CICIDSHybridEngine.predict_one (checked on a sample).
Output: parity/java_cicflowmeter_parity_v2.json
Run: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\java_cicflowmeter_parity_v2.py
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
PROJECT = P3.parents[1]
ML = PROJECT / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(P3))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ML))
from flow_feature_map import CICIDS_FEATURES  # noqa: E402
from exporter_parity import IMPROVED_TO_V4, _orig_utc_minute, agree  # noqa: E402

JAVA_CSV = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "java_cfm_out_friday" / "Friday-WorkingHours.pcap_Flow.csv"
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "java_cicflowmeter_parity_v2.json"
DAY = "7/7/2017"  # d/m/yyyy in the original CSV = Friday 7 July 2017
MATCH_FRACTION = 0.95
MODEL_DIR = ML / "runs" / "cicids_hybrid_v4" / "models"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_ref() -> pd.DataFrame:
    ref = pd.read_csv(ML / "data" / "cicids_dev.csv", low_memory=False)
    ref.columns = ref.columns.str.strip()
    ref = ref[ref["Timestamp"].astype(str).str.strip().str.startswith(DAY + " ")].copy()
    ref["_min"] = _orig_utc_minute(ref["Timestamp"])
    ref["Label"] = ref["Label"].astype(str).str.strip()
    return ref.dropna(subset=["_min"]).reset_index(drop=True)


def load_java() -> pd.DataFrame:
    j = pd.read_csv(JAVA_CSV, low_memory=False)
    j.columns = [c.strip() for c in j.columns]
    j = j.rename(columns=IMPROVED_TO_V4)
    t = pd.to_datetime(j["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    if t.isna().all():  # other CICFlowMeter builds write ISO-like timestamps
        t = pd.to_datetime(j["Timestamp"], errors="coerce")
    j["_min"] = t.dt.floor("min")
    return j.dropna(subset=["_min"]).reset_index(drop=True)


def reverse_id(fid: pd.Series) -> pd.Series:
    if len(fid) == 0:
        return fid.astype(str)
    p = fid.astype(str).str.split("-", expand=True)
    return p[1] + "-" + p[0] + "-" + p[3] + "-" + p[2] + "-" + p[4]


def window_filter(df: pd.DataFrame, win) -> pd.DataFrame:
    """Prefix runs: keep flows that start >= 1 min after the first packet and end >= 2 min before the last packet,
    so flows cut at either edge of the prefix are excluded. win = (start_utc, end_utc) or None."""
    if win is None:
        return df
    t0, t1 = win
    dur = pd.to_timedelta(pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0).clip(lower=0), unit="us")
    start = pd.to_datetime(df["_min"])
    keep = (start >= t0 + pd.Timedelta(minutes=1)) & (start + dur + pd.Timedelta(minutes=1) <= t1 - pd.Timedelta(minutes=2))
    return df[keep.to_numpy()].reset_index(drop=True)


def prefix_window():
    p = os.environ.get("PARITY_PREFIX_JSON")
    if not p:
        return None
    info = json.loads(Path(p).read_text(encoding="utf-8"))
    f = lambda s: pd.Timestamp(s).tz_convert(None)  # noqa: E731
    return f(info["first_packet_utc"]), f(info["last_packet_utc"]), info


def match(ref: pd.DataFrame, java: pd.DataFrame):
    num = lambda df: df[CICIDS_FEATURES].apply(pd.to_numeric, errors="coerce")  # noqa: E731
    rn, jn = num(ref), num(java)
    rd = np.log1p(np.abs(rn["Flow Duration"].to_numpy(float)))
    jd = np.log1p(np.abs(jn["Flow Duration"].to_numpy(float)))
    rp = np.log1p(rn["Total Fwd Packets"].to_numpy(float))
    jp = np.log1p(jn["Total Fwd Packets"].to_numpy(float))
    groups = {}
    for idx, (fid, m) in enumerate(zip(java["Flow ID"].astype(str).to_numpy(), java["_min"].to_numpy())):
        groups.setdefault((fid, m), []).append(idx)
    used = set()
    pairs, how = [], {"same_minute": 0, "adjacent_minute": 0, "reverse_direction": 0}
    rev = reverse_id(ref["Flow ID"]).to_numpy()
    fids = ref["Flow ID"].astype(str).to_numpy()
    mins = ref["_min"].to_numpy()
    one = np.timedelta64(1, "m")
    order = np.argsort(-rp)  # longer flows first (less ambiguous)
    for i in order:
        best = None
        for kind, keys in (("same_minute", [(fids[i], mins[i])]),
                           ("adjacent_minute", [(fids[i], mins[i] - one), (fids[i], mins[i] + one)]),
                           ("reverse_direction", [(rev[i], mins[i]), (rev[i], mins[i] - one), (rev[i], mins[i] + one)])):
            cands = [c for k in keys for c in groups.get(k, []) if c not in used]
            if cands:
                c = np.array(cands)
                cost = np.abs(jd[c] - rd[i]) + 0.1 * np.abs(jp[c] - rp[i])
                best = (int(c[int(np.argmin(cost))]), kind)
                break
        if best:
            used.add(best[0])
            pairs.append((int(i), best[0]))
            how[best[1]] += 1
    pairs.sort()
    ri = [p[0] for p in pairs]
    ji = [p[1] for p in pairs]
    return rn.iloc[ri].reset_index(drop=True), jn.iloc[ji].reset_index(drop=True), ref.iloc[ri]["Label"].to_numpy(), how


def per_feature(R: pd.DataFrame, J: pd.DataFrame) -> dict:
    out = {}
    for c in CICIDS_FEATURES:
        a = R[c].fillna(0).to_numpy(float)
        b = J[c].fillna(0).to_numpy(float)
        ok = agree(a, b)
        out[c] = {"exact": round(float((a == b).mean()), 4), "within_1pct": round(float(ok.mean()), 4),
                  "differs": round(float(1 - ok.mean()), 4), "matches": bool(ok.mean() >= MATCH_FRACTION)}
    return out


class BatchHybrid:
    """Vectorised copy of CICIDSHybridEngine.predict_one (same frozen files, read-only)."""

    def __init__(self):
        import joblib
        import tensorflow as tf
        cfg = joblib.load(MODEL_DIR / "hybrid_config.pkl")
        self.features, self.weights, self.threshold = cfg["feature_columns"], cfg["weights"], float(cfg["threshold"])
        self.rf = joblib.load(MODEL_DIR / "random_forest.pkl")
        self.xgb = joblib.load(MODEL_DIR / "xgboost.pkl")
        self.dnn = tf.keras.models.load_model(MODEL_DIR / "dnn.keras")
        self.scaler = joblib.load(MODEL_DIR / "dnn_scaler.pkl")

    def scores(self, df: pd.DataFrame) -> np.ndarray:
        X = df[self.features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        s = {"random_forest": self.rf.predict_proba(X)[:, 1],
             "xgboost": self.xgb.predict_proba(X)[:, 1],
             "dnn": self.dnn.predict(self.scaler.transform(X).astype("float32"), verbose=0, batch_size=4096)[:, 0]}
        return sum(self.weights[k] * s[k] for k in self.weights)


def rates(pred: np.ndarray, y: np.ndarray) -> dict:
    tp = int((pred & y).sum()); fn = int((~pred & y).sum()); fp = int((pred & ~y).sum()); tn = int((~pred & ~y).sum())
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "recall": round(tp / max(1, tp + fn), 4), "fpr": round(fp / max(1, fp + tn), 4)}


def main() -> None:
    frozen_before = {p.name: sha256(p) for p in sorted(MODEL_DIR.iterdir()) if p.is_file()}
    ref, java = load_ref(), load_java()
    pw = prefix_window()
    win = (pw[0], pw[1]) if pw else None
    ref_day_rows = len(ref)
    ref, java = window_filter(ref, win), window_filter(java, win)
    R, J, labels, how = match(ref, java)
    y = labels != "BENIGN"
    pf = per_feature(R, J)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "exporter": {"tool": "official CICFlowMeter", "commit": "98a5ebad0df579cc8b43eedd3421b3ae87699901",
                     "image": "sentinel-cicflowmeter:98a5eba", "mode": "offline, --network none"},
        "pcap": ("PREFIX of Friday-WorkingHours.pcap (unfinished download; MD5 not checkable)" if pw else "Friday-WorkingHours.pcap (official CIC download, MD5 verified)"),
        "reference": "data/cicids_dev.csv rows dated 7/7/2017 (original CICIDS2017 extraction = v4 training contract)",
        "matching": {"reference_rows": int(len(ref)), "java_flows": int(len(java)), "matched": int(len(R)),
                     "match_rate": round(len(R) / max(1, len(ref)), 4), "how": how,
                     "reference_labels": {k: int(v) for k, v in ref["Label"].value_counts().items()},
                     "matched_labels": {k: int(v) for k, v in pd.Series(labels).value_counts().items()}},
        "prefix": ({"window_utc": [str(win[0]), str(win[1])], "friday_reference_rows_whole_day": ref_day_rows,
                    "pcap_prefix_info": pw[2],
                    "edge_rule": "flows starting <1 min after the first packet or ending <2 min before the last are excluded"}
                   if pw else None),
        "rule": {"rel_tol": 0.01, "abs_tol": 1e-6, "match_fraction": MATCH_FRACTION},
        "features_differing": int(sum(not v["matches"] for v in pf.values())),
        "features_exact_on_all_pairs": int(sum(v["exact"] == 1.0 for v in pf.values())),
        "per_feature": pf,
    }
    print("matched", len(R), "of", len(ref), how, "differing", report["features_differing"], "/ 79")

    eng = BatchHybrid()
    from hybrid_engine import CICIDSHybridEngine  # equivalence check on a sample
    ref_eng = CICIDSHybridEngine(run_dir=ML / "runs" / "cicids_hybrid_v4")
    if len(R) == 0:
        report["frozen_v4_predictions"] = {"threshold": eng.threshold, "note": "no Friday training rows inside this window"}
    else:
        sample = R.sample(n=min(50, len(R)), random_state=1)
        batch_s = eng.scores(sample)
        one_s = np.array([ref_eng.predict_one(dict(zip(CICIDS_FEATURES, r)))["attack_score"] for r in sample[CICIDS_FEATURES].to_numpy()])
        max_diff = float(np.max(np.abs(batch_s - one_s)))
        sr, sj = eng.scores(R), eng.scores(J)
        pr, pj = sr >= eng.threshold, sj >= eng.threshold
        report["frozen_v4_predictions"] = {
            "threshold": eng.threshold, "batch_vs_predict_one_max_abs_diff": max_diff,
            "prediction_agreement": round(float((pr == pj).mean()), 4),
            "agreement_on_attack_rows": round(float((pr[y] == pj[y]).mean()), 4) if y.any() else None,
            "agreement_on_benign_rows": round(float((pr[~y] == pj[~y]).mean()), 4) if (~y).any() else None,
            "original_rows": rates(pr, y), "java_rows": rates(pj, y),
            "median_abs_score_diff": round(float(np.median(np.abs(sr - sj))), 4),
            "caveat": "cicids_dev.csv rows were used to develop the v4 model, so scores on the original rows are optimistic; "
                      "the question here is whether Java rows get the SAME predictions.",
        }
    # Benign/FPR: the dev CSV holds no Friday BENIGN rows, so benign labels come from the corrected re-extraction
    # (Engelen et al., improved friday.csv; timestamps already UTC), matched to Java flows by Flow ID + minute.
    imp = pd.read_csv(ML / "data" / "cicids2017_improved" / "friday.csv", usecols=["Flow ID", "Timestamp", "Label"], low_memory=False)
    imp = imp[imp["Label"].astype(str).str.strip().str.upper() == "BENIGN"].copy()
    imp["_min"] = pd.to_datetime(imp["Timestamp"], errors="coerce").dt.floor("min")
    benign_keys = set(zip(imp["Flow ID"].astype(str), imp["_min"]))
    jk = list(zip(java["Flow ID"].astype(str), java["_min"]))
    is_benign = np.array([k in benign_keys for k in jk])
    jb = java[is_benign]
    sb = eng.scores(jb)
    report["benign_fpr_via_improved_labels"] = {
        "java_flows_labelled_benign": int(len(jb)),
        "java_alerts": int((sb >= eng.threshold).sum()),
        "fpr": round(float((sb >= eng.threshold).mean()), 4) if len(jb) else None,
        "caveat": "benign labels come from the corrected re-extraction, not the training CSV; key = Flow ID + start minute.",
    }
    print("benign via improved labels:", report["benign_fpr_via_improved_labels"])
    frozen_after = {p.name: sha256(p) for p in sorted(MODEL_DIR.iterdir()) if p.is_file()}
    report["frozen_models_unchanged"] = frozen_before == frozen_after
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["frozen_v4_predictions"], indent=1))
    print("wrote", OUT)


if __name__ == "__main__":
    main()
