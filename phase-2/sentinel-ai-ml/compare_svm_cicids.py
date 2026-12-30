"""Compare a Support Vector Machine with the deployed RF + XGBoost + DNN models on exactly the same data and split.

Same file (data/cicids_dev.csv), same split, same threshold rule (validation only, false alarms <= 5%) and same metrics as
train_hybrid_cicids.py: the functions are taken from that file. The SVM is for comparison only. It is not deployed.

  linear_svm   LinearSVC on all training rows
  rbf_svm      SVC with an RBF kernel on a random 15,000 training rows (its cost grows faster than the square of the rows)
C is chosen on the validation rows. The test rows are scored once, after everything is fixed.

Run in phase-2/sentinel-ai-ml:  .venv-team\\Scripts\\python.exe compare_svm_cicids.py
Writes runs/svm_comparison_v1/svm_results.json and SVM_COMPARISON.md
"""
from __future__ import annotations

import ast
import json
import os
import time
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "4")

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC, LinearSVC

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "svm_comparison_v1"
HYBRID = HERE / "runs" / "cicids_hybrid_v4" / "reports" / "hybrid_results.json"
SEED, FPR_LIMIT, RBF_ROWS = 42, 0.05, 15000

# train_hybrid_cicids.py trains when imported, so only its functions are loaded.
_tree = ast.parse((HERE / "train_hybrid_cicids.py").read_text(encoding="utf-8"))
_tree.body = [n for n in _tree.body if isinstance(n, ast.FunctionDef)]
exec(compile(_tree, "train_hybrid_cicids.py", "exec"))


def load():
    df = pd.read_csv(HERE / "data" / "cicids_dev.csv", low_memory=False)
    df.columns = df.columns.str.strip()
    labels = df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
    excluded = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label", "Fwd Header Length.1"}
    X = df[[c for c in df.columns if c not in excluded]].apply(pd.to_numeric, errors="coerce")
    X = X.replace([float("inf"), float("-inf")], np.nan).fillna(0)
    y = (labels != "BENIGN").astype("int8").to_numpy()
    return X, y, split_exact_feature_groups(X, y)[0]  # noqa: F821


def unit(scores, low, high):
    """Distances from the SVM boundary to 0..1, because the threshold rule expects that range. The order does not change."""
    return np.clip((scores - low) / (high - low), 0, 1)


def main() -> None:
    X, y, split = load()
    parts = {p: split == p for p in ("train", "validation", "test")}
    rows = {p: int(m.sum()) for p, m in parts.items()}
    hybrid = json.loads(HYBRID.read_text(encoding="utf-8"))
    if rows != hybrid["split_rows"]:
        raise SystemExit(f"The split differs from the hybrid's: {rows} and {hybrid['split_rows']}")
    Xt, Xv, Xs = (X.loc[parts[p]].to_numpy("float64") for p in ("train", "validation", "test"))
    yt, yv, ys = (y[parts[p]] for p in ("train", "validation", "test"))
    pick = np.random.default_rng(SEED).choice(len(Xt), min(RBF_ROWS, len(Xt)), replace=False)
    plans = {
        "linear_svm": (Xt, yt, lambda c: LinearSVC(C=c, class_weight="balanced", dual=False, random_state=SEED), (0.1, 1.0)),
        "rbf_svm": (Xt[pick], yt[pick], lambda c: SVC(C=c, kernel="rbf", gamma="scale", class_weight="balanced", cache_size=200), (10.0, 100.0)),
    }
    out = {}
    for name, (xa, ya, build, cs) in plans.items():
        best = None
        for c in cs:
            t0 = time.time()
            model = make_pipeline(StandardScaler(), build(c)).fit(xa, ya)
            fit_s, sv = time.time() - t0, model.decision_function(Xv)
            low, high = float(sv.min()), float(sv.max())
            val = choose_threshold(yv, unit(sv, low, high))  # noqa: F821
            print(name, c, f"{fit_s:.1f}s", round(val["attack_recall"], 4), round(val["false_positive_rate"], 4), flush=True)
            if best is None or (val["attack_recall"], val["macro_f1"]) > (best[1]["attack_recall"], best[1]["macro_f1"]):
                best = (c, val, model, low, high, fit_s)
        c, val, model, low, high, fit_s = best
        t0 = time.time()
        ss = model.decision_function(Xs)
        test = binary_metrics(ys, unit(ss, low, high), val["threshold"])  # noqa: F821
        out[name] = {"C": c, "training_rows": len(xa), "training_seconds": round(fit_s, 1), "microseconds_per_flow": round((time.time() - t0) / len(Xs) * 1e6, 1),
                     "test_roc_auc": round(float(roc_auc_score(ys, ss)), 5), "validation_operating_point": val, "test_at_validation_threshold": test}
    OUT.mkdir(parents=True, exist_ok=True)
    note = ["Development sample of CICIDS2017, not an independent test. The SVMs were not tested on unseen attack days. Earlier project models trained without the Friday data found only 0% to 2.14% of its attacks.",
            "The test rows were already used once to report the hybrid, so this is a comparison, not new evidence for any model.",
            f"The RBF SVM saw {len(pick)} training rows and the other models {rows['train']}."]
    (OUT / "svm_results.json").write_text(json.dumps({"split_rows": rows, "fpr_limit": FPR_LIMIT, "seed": SEED, "svm": out, "limitations": note}, indent=2), encoding="utf-8")
    table = [(n, m["test_at_validation_threshold"], m["training_seconds"]) for n, m in {**out, **hybrid["base_models"]}.items()]
    table.append(("hybrid (deployed)", hybrid["hybrid"]["test"], None))
    md = ["# SVM compared with the deployed models", "", f"CICIDS2017 development sample, {rows['test']} test connections, same split and threshold rule for all.", "",
          "| Model | Accuracy | Attacks found | False alarms | Macro F1 | Training (s) |", "|---|---|---|---|---|---|"]
    md += [f"| {n} | {m['accuracy']:.2%} | {m['attack_recall']:.2%} | {m['false_positive_rate']:.2%} | {m['macro_f1']:.4f} | {'-' if s is None else s} |" for n, m, s in table]
    (OUT / "SVM_COMPARISON.md").write_text("\n".join(md + [""] + [f"- {n}" for n in note]) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
