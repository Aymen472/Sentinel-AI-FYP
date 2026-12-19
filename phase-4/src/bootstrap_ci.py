"""95% bootstrap confidence intervals for the Phase 4 UEBA held-out results (read-only).

Nothing is retrained and no model file is written. The script:
  1. Rebuilds each held-out test split with the same deterministic code used in training
     (SPEDIA chronological split; Sentinel-AI V3 seeded generator, day_index >= 70).
  2. Loads the FROZEN engine bundles (models/spedia_bundle.pkl, models/insider_model_bundle.pkl)
     and re-scores the test split.
  3. Confirms the confusion matrix reproduces the published report exactly; a track that does not
     reproduce is reported as such and gets no CI (we never publish CIs for numbers we can't reproduce).
  4. Runs a seeded non-parametric bootstrap over test rows and a per-user block (cluster) bootstrap,
     and writes both side by side to reports/bootstrap_ci.json.

Usage (Phase 4 venv):
  .\\.venv-phase4\\Scripts\\python.exe .\\src\\bootstrap_ci.py [--resamples 2000]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

SRC_DIR = Path(__file__).resolve().parent
PHASE4_ROOT = SRC_DIR.parent
sys.path.insert(0, str(SRC_DIR))

from eval_utils import compute_metrics  # noqa: E402
from insider_engine import InsiderThreatEngine  # noqa: E402

BOOT_SEED = 2026


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def spedia_test_split() -> pd.DataFrame:
    """Identical to run_spedia_benchmark() split + role assignment (no fitting)."""
    from train_spedia_benchmark import build_spedia_hourly_windows

    win = build_spedia_hourly_windows(PHASE4_ROOT / "data" / "spedia" / "logs_SPEDIA.csv")
    train_cutoff = pd.Timestamp("2025-03-20 00:00:00")
    val_cutoff = pd.Timestamp("2025-03-26 00:00:00")
    raw_train = win[win["win_1h"] < train_cutoff].copy()
    train_df = raw_train[raw_train["label"] == 0].copy()
    test_df = win[win["win_1h"] >= val_cutoff].copy()
    user_role_map = (
        train_df.groupby("user_id")["primary_activity"]
        .agg(lambda s: str(s.mode().iloc[0]) if not s.empty else "general")
        .to_dict()
    )
    test_df["role"] = test_df["user_id"].map(user_role_map).fillna("general")
    return test_df


def v3_test_split() -> pd.DataFrame:
    """Identical to train_and_evaluate(seed=42) split: seeded synthetic generator, day_index >= 70."""
    from train_sentinel_v3 import generate_sentinel_v3_dataset

    df = generate_sentinel_v3_dataset(seed=42)
    return df[df["day_index"] >= 70].copy()


def _metrics_from_counts(tp: np.ndarray, fp: np.ndarray, fn: np.ndarray, tn: np.ndarray) -> Dict[str, np.ndarray]:
    prec = np.divide(tp, tp + fp, out=np.zeros_like(tp, dtype=float), where=(tp + fp) > 0)
    rec = np.divide(tp, tp + fn, out=np.zeros_like(tp, dtype=float), where=(tp + fn) > 0)
    f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros_like(prec), where=(prec + rec) > 0)
    fpr = np.divide(fp, fp + tn, out=np.zeros_like(fp, dtype=float), where=(fp + tn) > 0)
    acc = (tp + tn) / (tp + fp + fn + tn)
    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "fpr": fpr}


def bootstrap(y: np.ndarray, pred: np.ndarray, score: np.ndarray, n: int) -> Dict[str, Dict[str, float]]:
    rng = np.random.default_rng(BOOT_SEED)
    idx = rng.integers(0, len(y), size=(n, len(y)))
    yy, pp = y[idx], pred[idx]
    tp = ((yy == 1) & (pp == 1)).sum(axis=1).astype(float)
    fp = ((yy == 0) & (pp == 1)).sum(axis=1).astype(float)
    fn = ((yy == 1) & (pp == 0)).sum(axis=1).astype(float)
    tn = ((yy == 0) & (pp == 0)).sum(axis=1).astype(float)
    dist = _metrics_from_counts(tp, fp, fn, tn)
    aucs = []
    for row in idx:
        if len(np.unique(y[row])) == 2:
            aucs.append(roc_auc_score(y[row], score[row]))
    dist["roc_auc"] = np.asarray(aucs, dtype=float)

    point_counts = [np.array([float(v)]) for v in (
        ((y == 1) & (pred == 1)).sum(), ((y == 0) & (pred == 1)).sum(),
        ((y == 1) & (pred == 0)).sum(), ((y == 0) & (pred == 0)).sum())]
    point = {k: float(v[0]) for k, v in _metrics_from_counts(*point_counts).items()}
    point["roc_auc"] = float(roc_auc_score(y, score))

    out: Dict[str, Dict[str, float]] = {}
    for k, d in dist.items():
        out[k] = {
            "point": round(point[k], 4),
            "ci95_low": round(float(np.percentile(d, 2.5)), 4),
            "ci95_high": round(float(np.percentile(d, 97.5)), 4),
            "bootstrap_std": round(float(np.std(d)), 4),
        }
    return out


def block_bootstrap(y: np.ndarray, pred: np.ndarray, score: np.ndarray, users: np.ndarray, n: int) -> Dict[str, Any]:
    """Resample whole users with replacement, keeping all rows of a drawn user together."""
    rng = np.random.default_rng(BOOT_SEED)
    names, code = np.unique(users.astype(str), return_inverse=True)
    k = len(names)
    per_user = np.stack([np.bincount(code, weights=m.astype(float), minlength=k) for m in (
        (y == 1) & (pred == 1), (y == 0) & (pred == 1), (y == 1) & (pred == 0), (y == 0) & (pred == 0))], axis=1)
    draws = rng.multinomial(k, np.full(k, 1.0 / k), size=n)  # times each user was drawn
    tp, fp, fn, tn = (draws @ per_user).T
    has_pos, has_neg = (tp + fn) > 0, (fp + tn) > 0
    both = has_pos & has_neg
    dist = _metrics_from_counts(tp, fp, fn, tn)
    dist["roc_auc"] = np.array([roc_auc_score(y, score, sample_weight=draws[i][code]) for i in np.flatnonzero(both)])
    # Recall/F1/precision need at least one malicious row, FPR at least one normal row.
    for m, ok in (("precision", has_pos), ("recall", has_pos), ("f1", has_pos), ("fpr", has_neg)):
        dist[m] = dist[m][ok]
    rows = np.bincount(code)
    pos_rows = np.bincount(code, weights=(y == 1).astype(float))
    return {
        "users": int(k),
        "users_with_malicious_rows": int((pos_rows > 0).sum()),
        "largest_user_share_of_rows": round(float(rows.max() / rows.sum()), 4),
        "largest_user_share_of_malicious_rows": round(float(pos_rows.max() / pos_rows.sum()), 4),
        "resamples_without_both_classes": int((~both).sum()),
        "ci": {m: {
            "ci95_low": round(float(np.percentile(d, 2.5)), 4),
            "ci95_high": round(float(np.percentile(d, 97.5)), 4),
            "bootstrap_std": round(float(np.std(d)), 4),
        } for m, d in dist.items()},
    }


def run_track(name: str, bundle_rel: str, report_rel: str, split_fn, n: int) -> Tuple[str, Dict[str, Any]]:
    bundle = PHASE4_ROOT / bundle_rel
    report = json.loads((PHASE4_ROOT / report_rel).read_text(encoding="utf-8"))
    published = report["ablation_held_out_test"]["hybrid_ueba_risk_engine"]

    engine = InsiderThreatEngine.load(bundle)  # read-only load of the frozen bundle
    test_df = split_fn()
    y = test_df["label"].to_numpy(dtype=int)
    scored = engine.score_dataframe(test_df)
    pred = scored["alert"].astype(int).to_numpy()
    risk = scored["risk_score"].to_numpy(dtype=float)
    reproduced = compute_metrics(y, pred, risk)

    keys = ("tn", "fp", "fn", "tp")
    matches = all(int(reproduced[k]) == int(published[k]) for k in keys)
    block: Dict[str, Any] = {
        "bundle": bundle_rel,
        "bundle_sha256": sha256_file(bundle),
        "test_rows": int(len(y)),
        "test_malicious": int(y.sum()),
        "published_confusion": {k: published[k] for k in keys},
        "reproduced_confusion": {k: reproduced[k] for k in keys},
        "reproduction_matches_report": matches,
    }
    if matches:
        block["ci"] = bootstrap(y, pred, risk, n)
        block["user_block_bootstrap"] = block_bootstrap(y, pred, risk, test_df["user_id"].to_numpy(), n)
    else:
        block["ci"] = {}
        block["note"] = "Re-scoring did not reproduce the published confusion matrix; no CI reported for this track."
    return name, block


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--resamples", type=int, default=2000)
    args = ap.parse_args()

    tracks: Dict[str, Any] = {}
    for name, bundle_rel, report_rel, fn in [
        ("Track A - SPEDIA 2025 (real logs)", "models/spedia_bundle.pkl", "reports/spedia_evaluation.json", spedia_test_split),
        ("Track B - Sentinel-AI V3 (synthetic)", "models/insider_model_bundle.pkl", "reports/sentinel_v3_evaluation.json", v3_test_split),
    ]:
        try:
            k, v = run_track(name, bundle_rel, report_rel, fn, args.resamples)
            tracks[k] = v
        except Exception as exc:  # keep the other track's result
            tracks[name] = {"error": f"{type(exc).__name__}: {exc}", "reproduction_matches_report": False, "ci": {}}

    out = {
        "module": "phase-4-bootstrap-ci",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "resamples": args.resamples,
        "bootstrap_seed": BOOT_SEED,
        "method": (
            f"Percentile bootstrap ({args.resamples} resamples, seed {BOOT_SEED}) over held-out test rows, "
            "re-scored with the frozen engine bundles (no retraining). Assumes rows are independent."
        ),
        "method_user_block": (
            f"Percentile block bootstrap ({args.resamples} resamples, seed {BOOT_SEED}): whole users are drawn with "
            "replacement, so correlated rows of one user stay together. Point estimates are the same as in 'ci'. "
            "With few users (see users / users_with_malicious_rows) these intervals are themselves rough."
        ),
        "tracks": tracks,
    }
    dest = PHASE4_ROOT / "reports" / "bootstrap_ci.json"
    dest.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
