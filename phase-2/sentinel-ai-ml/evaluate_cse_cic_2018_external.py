"""Train on CICIDS2017 common flow features and evaluate on an external 2018 day.

The CSE-CIC-IDS2018 file is an external benchmark. Its processed CSV omits
Source Port, so this run trains a separate 78-feature model using CICIDS2017
only. The 2018 rows are used only once for final evaluation, never for fitting
or threshold selection. Existing active models are not modified.
"""
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier


ROOT = Path(__file__).resolve().parent
TRAIN_FILE = ROOT / "data" / "cicids_dev.csv"
EXTERNAL_FILE = ROOT / "data" / "external_cse_cic_ids2018" / "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv"
RUN_DIR = ROOT / "runs" / "cicids_to_cse_cic2018_v3"
MODEL_DIR = RUN_DIR / "models"
REPORT_DIR = RUN_DIR / "reports"
SEED = 42
FPR_LIMIT = 0.05
CHUNK_SIZE = 25_000

# CSE-CIC-IDS2018's published processed-flow schema uses shortened CICFlowMeter
# headers. Values are mapped by name; no input feature is fabricated.
ALIASES = {
    "Destination Port": "Dst Port",
    "Total Fwd Packets": "Tot Fwd Pkts",
    "Total Backward Packets": "Tot Bwd Pkts",
    "Total Length of Fwd Packets": "TotLen Fwd Pkts",
    "Total Length of Bwd Packets": "TotLen Bwd Pkts",
    "Fwd Packet Length Max": "Fwd Pkt Len Max",
    "Fwd Packet Length Min": "Fwd Pkt Len Min",
    "Fwd Packet Length Mean": "Fwd Pkt Len Mean",
    "Fwd Packet Length Std": "Fwd Pkt Len Std",
    "Bwd Packet Length Max": "Bwd Pkt Len Max",
    "Bwd Packet Length Min": "Bwd Pkt Len Min",
    "Bwd Packet Length Mean": "Bwd Pkt Len Mean",
    "Bwd Packet Length Std": "Bwd Pkt Len Std",
    "Fwd Header Length": "Fwd Header Len",
    "Bwd Header Length": "Bwd Header Len",
    "Flow Bytes/s": "Flow Byts/s",
    "Flow Packets/s": "Flow Pkts/s",
    "Fwd Packets/s": "Fwd Pkts/s",
    "Bwd Packets/s": "Bwd Pkts/s",
    "Min Packet Length": "Pkt Len Min",
    "Max Packet Length": "Pkt Len Max",
    "Packet Length Mean": "Pkt Len Mean",
    "Packet Length Std": "Pkt Len Std",
    "Packet Length Variance": "Pkt Len Var",
    "FIN Flag Count": "FIN Flag Cnt",
    "SYN Flag Count": "SYN Flag Cnt",
    "RST Flag Count": "RST Flag Cnt",
    "PSH Flag Count": "PSH Flag Cnt",
    "ACK Flag Count": "ACK Flag Cnt",
    "URG Flag Count": "URG Flag Cnt",
    "CWE Flag Count": "CWE Flag Count",
    "ECE Flag Count": "ECE Flag Cnt",
    "Average Packet Size": "Pkt Size Avg",
    "Avg Fwd Segment Size": "Fwd Seg Size Avg",
    "Avg Bwd Segment Size": "Bwd Seg Size Avg",
    "Fwd Avg Bytes/Bulk": "Fwd Byts/b Avg",
    "Fwd Avg Packets/Bulk": "Fwd Pkts/b Avg",
    "Fwd Avg Bulk Rate": "Fwd Blk Rate Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Byts/b Avg",
    "Bwd Avg Packets/Bulk": "Bwd Pkts/b Avg",
    "Bwd Avg Bulk Rate": "Bwd Blk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts",
    "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts",
    "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "Fwd IAT Total": "Fwd IAT Tot",
    "Bwd IAT Total": "Bwd IAT Tot",
    "Init_Win_bytes_forward": "Init Fwd Win Byts",
    "Init_Win_bytes_backward": "Init Bwd Win Byts",
    "act_data_pkt_fwd": "Fwd Act Data Pkts",
    "min_seg_size_forward": "Fwd Seg Size Min",
}


def metrics(y_true, scores, threshold):
    pred = (scores >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    report = classification_report(
        y_true, pred, labels=[0, 1], target_names=["BENIGN", "ATTACK"],
        output_dict=True, zero_division=0,
    )
    return {
        "rows": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, pred)),
        "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
        "attack_precision": float(precision_score(y_true, pred, zero_division=0)),
        "attack_recall": float(recall_score(y_true, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "classification_report": report,
    }


def threshold_choice(y, score):
    candidates = np.unique(np.concatenate(([0.0], np.quantile(score, np.linspace(0, 1, 201)), [1.0])))
    y = np.asarray(y, dtype="int8")
    pred = score[None, :] >= candidates[:, None]
    pos = y == 1
    neg = ~pos
    tp = np.sum(pred[:, pos], axis=1)
    fp = np.sum(pred[:, neg], axis=1)
    fn = np.sum(~pred[:, pos], axis=1)
    tn = np.sum(~pred[:, neg], axis=1)
    recall = tp / np.maximum(tp + fn, 1)
    fpr = fp / np.maximum(fp + tn, 1)
    precision_attack = tp / np.maximum(tp + fp, 1)
    precision_benign = tn / np.maximum(tn + fn, 1)
    recall_benign = tn / np.maximum(tn + fp, 1)
    f1_attack = 2 * precision_attack * recall / np.maximum(precision_attack + recall, 1e-12)
    f1_benign = 2 * precision_benign * recall_benign / np.maximum(precision_benign + recall_benign, 1e-12)
    macro_f1 = (f1_attack + f1_benign) / 2
    accuracy = (tp + tn) / max(len(y), 1)
    feasible = np.flatnonzero(fpr <= FPR_LIMIT)
    if not len(feasible):
        raise RuntimeError("No validation threshold meets the 5% FPR limit")
    best = max(feasible, key=lambda i: (recall[i], macro_f1[i], accuracy[i]))
    value = float(candidates[best])
    return {"threshold": value, **metrics(y, score, value)}


def exact_group_split(X, y):
    # Resolve ambiguous feature signatures before splitting; a shared signature
    # with conflicting binary labels is excluded from this experiment.
    sig = pd.util.hash_pandas_object(X, index=False).to_numpy(dtype="uint64")
    table = pd.DataFrame({"sig": sig, "label": y}).groupby("sig")["label"].nunique()
    ambiguous = set(table[table > 1].index.tolist())
    keep = ~pd.Series(sig).isin(ambiguous).to_numpy()
    X, y, sig = X.loc[keep].reset_index(drop=True), y[keep], sig[keep]
    rng = np.random.default_rng(SEED)
    assign = {}
    group_counts = {}
    for cls in (0, 1):
        groups = np.unique(sig[y == cls])
        rng.shuffle(groups)
        group_counts["BENIGN" if cls == 0 else "ATTACK"] = int(len(groups))
        a, b = int(len(groups) * .70), int(len(groups) * .85)
        for g in groups[:a]: assign[int(g)] = "train"
        for g in groups[a:b]: assign[int(g)] = "validation"
        for g in groups[b:]: assign[int(g)] = "test"
    split = np.array([assign[int(g)] for g in sig])
    for part in ("train", "validation", "test"):
        if set(np.unique(y[split == part])) != {0, 1}:
            raise ValueError(f"Missing binary class in {part} split")
    return X, y, split, group_counts, int(len(ambiguous))


def main():
    if RUN_DIR.exists():
        raise FileExistsError(f"Preserving prior results: {RUN_DIR}")
    if not TRAIN_FILE.exists() or not EXTERNAL_FILE.exists():
        raise FileNotFoundError("Required CICIDS2017 development file or external CSE-CIC-IDS2018 file is missing")
    MODEL_DIR.mkdir(parents=True)
    REPORT_DIR.mkdir(parents=True)

    # 2017 feature list is loaded from the active CICIDS hybrid. Source Port is
    # excluded because the external public CSV has no corresponding column.
    print("Loading 2017 development rows and auditing signatures...", flush=True)
    active_config = joblib.load(ROOT / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")
    features = [f for f in active_config["feature_columns"] if f != "Source Port"]
    df = pd.read_csv(TRAIN_FILE, low_memory=False)
    df.columns = df.columns.str.strip()
    label_text = df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
    X = df[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    y = (label_text != "BENIGN").astype("int8").to_numpy()
    X, y, split, group_counts, ambiguous = exact_group_split(X, y)
    train, val, test = (split == s for s in ("train", "validation", "test"))
    Xtr, Xv, Xt = X.loc[train], X.loc[val], X.loc[test]
    ytr, yv, yt = y[train], y[val], y[test]

    models = {
        "random_forest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=SEED, n_jobs=4),
        "xgboost": XGBClassifier(n_estimators=200, max_depth=8, learning_rate=.08, subsample=.9, colsample_bytree=.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED),
    }
    val_p, test_p = {}, {}
    durations = {}
    for name, model in models.items():
        print(f"Training {name}...", flush=True)
        start = time.time(); model.fit(Xtr, ytr); durations[name] = round(time.time() - start, 2)
        val_p[name] = model.predict_proba(Xv)[:, 1]
        test_p[name] = model.predict_proba(Xt)[:, 1]
        joblib.dump(model, MODEL_DIR / f"{name}.pkl")

    print("Training DNN...", flush=True)
    tf.keras.utils.set_random_seed(SEED)
    scaler = StandardScaler()
    Xtr_s = scaler.fit_transform(Xtr).astype("float32")
    Xv_s = scaler.transform(Xv).astype("float32")
    Xt_s = scaler.transform(Xt).astype("float32")
    classes = np.unique(ytr)
    cw = compute_class_weight(class_weight="balanced", classes=classes, y=ytr)
    class_weights = {int(k): float(v) for k, v in zip(classes, cw)}
    dnn = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(len(features),)),
        tf.keras.layers.Dense(128, activation="relu"), tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(.30), tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dropout(.20), tf.keras.layers.Dense(1, activation="sigmoid"),
    ])
    dnn.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=.001), loss="binary_crossentropy", metrics=["accuracy"])
    start = time.time()
    dnn.fit(Xtr_s, ytr, validation_data=(Xv_s, yv), epochs=30, batch_size=512,
            class_weight=class_weights,
            callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=4, restore_best_weights=True)], verbose=0)
    durations["dnn"] = round(time.time() - start, 2)
    val_p["dnn"] = dnn.predict(Xv_s, batch_size=1024, verbose=0).ravel()
    test_p["dnn"] = dnn.predict(Xt_s, batch_size=1024, verbose=0).ravel()
    dnn.save(MODEL_DIR / "dnn.keras"); joblib.dump(scaler, MODEL_DIR / "dnn_scaler.pkl")

    print("Selecting ensemble weights and threshold on 2017 validation only...", flush=True)
    candidates = []
    for rf_tenths in range(1, 9):
        for xgb_tenths in range(1, 10 - rf_tenths):
            dnn_tenths = 10 - rf_tenths - xgb_tenths
            if dnn_tenths < 1: continue
            weights = {"random_forest": rf_tenths / 10, "xgboost": xgb_tenths / 10, "dnn": dnn_tenths / 10}
            score = sum(weights[n] * val_p[n] for n in weights)
            choice = threshold_choice(yv, score)
            candidates.append((choice["attack_recall"], choice["macro_f1"], choice["accuracy"], weights, choice))
    _, _, _, weights, val_choice = max(candidates, key=lambda item: item[:3])
    frozen_threshold = val_choice["threshold"]
    test_score = sum(weights[n] * test_p[n] for n in weights)
    internal_test = metrics(yt, test_score, frozen_threshold)

    # Schema audit: every learned input must have an explicit source column.
    print("Auditing external schema before final test...", flush=True)
    header = pd.read_csv(EXTERNAL_FILE, nrows=0).columns.str.strip().tolist()
    source_for = {f: ALIASES.get(f, f) for f in features}
    missing = [f for f, src in source_for.items() if src not in header]
    if missing:
        raise ValueError(f"Unmapped external features: {missing}")
    if "Source Port" in header:
        raise ValueError("Unexpected Source Port column; revise the frozen mapping audit")

    # Freeze all model choices before the external file is opened for prediction.
    config = {"features": features, "weights": weights, "threshold": frozen_threshold,
              "fpr_limit": FPR_LIMIT, "external_file": EXTERNAL_FILE.name,
              "source_for_feature": source_for, "source_port_excluded": True}
    joblib.dump(config, MODEL_DIR / "cross_dataset_config.pkl")

    expected_size = 382840456
    if EXTERNAL_FILE.stat().st_size != expected_size:
        raise ValueError(f"External file size mismatch: {EXTERNAL_FILE.stat().st_size}")
    digest = hashlib.sha256()
    with EXTERNAL_FILE.open("rb") as fh:
        for block in iter(lambda: fh.read(4 * 1024 * 1024), b""): digest.update(block)

    print("Scoring frozen model on external CSE-CIC-IDS2018 file...", flush=True)
    matrix = np.zeros((2, 2), dtype=np.int64)
    category_counts = {}
    category_detected = {}
    label_counts = {}
    row_count = 0
    for chunk in pd.read_csv(EXTERNAL_FILE, chunksize=CHUNK_SIZE, low_memory=False):
        chunk.columns = chunk.columns.str.strip()
        labels = chunk["Label"].astype(str).str.strip()
        if labels.isna().any() or labels.str.lower().isin(["", "nan", "none"]).any():
            raise ValueError("External holdout contains missing labels")
        y_chunk = (labels.str.lower() != "benign").astype("int8").to_numpy()
        Xc = chunk[[source_for[f] for f in features]].copy()
        Xc.columns = features
        Xc = Xc.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        Z = np.asarray(scaler.transform(Xc), dtype="float32")
        prob = {
            "random_forest": models["random_forest"].predict_proba(Xc)[:, 1],
            "xgboost": models["xgboost"].predict_proba(Xc)[:, 1],
            "dnn": dnn.predict(Z, batch_size=2048, verbose=0).ravel(),
        }
        score = sum(weights[n] * prob[n] for n in weights)
        pred = (score >= frozen_threshold).astype("int8")
        matrix += confusion_matrix(y_chunk, pred, labels=[0, 1])
        for label in labels.unique():
            count = int((labels == label).sum())
            label_counts[label] = label_counts.get(label, 0) + count
            if label.lower() != "benign":
                category_counts[label] = category_counts.get(label, 0) + count
                category_detected[label] = category_detected.get(label, 0) + int(pred[labels.to_numpy() == label].sum())
        row_count += len(chunk)
        print(f"Scored external rows: {row_count:,}", flush=True)

    tn, fp, fn, tp = [int(v) for v in matrix.ravel()]
    external = {
        "rows": row_count,
        "label_counts": label_counts,
        "accuracy": float((tn + tp) / max(row_count, 1)),
        "balanced_accuracy": float((tp / max(tp + fn, 1) + tn / max(tn + fp, 1)) / 2),
        "attack_precision": float(tp / max(tp + fp, 1)),
        "attack_recall": float(tp / max(tp + fn, 1)),
        "false_positive_rate": float(fp / max(fp + tn, 1)),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "attack_category_recall": {k: {"support": v, "detected": category_detected[k], "recall": category_detected[k] / v} for k, v in category_counts.items()},
    }
    report = {
        "protocol": "Train on CICIDS2017 development sample with exact feature-signature groups split into train/validation/test. Select RF/XGB/DNN weights and threshold only on 2017 validation. Freeze choices before scoring the separate CSE-CIC-IDS2018 Friday 2018-02-23 file. No 2018 labels/scores used for fitting or tuning.",
        "external_dataset": "CSE-CIC-IDS2018, official processed traffic CSV; Friday 2018-02-23 (Brute Force-Web, Brute Force-XSS, SQL Injection per dataset schedule)",
        "external_source_url": "https://www.unb.ca/cic/datasets/ids-2018.html",
        "file": EXTERNAL_FILE.name,
        "file_bytes": EXTERNAL_FILE.stat().st_size,
        "file_sha256": digest.hexdigest(),
        "feature_schema": {"cicids2017_features": len(features) + 1, "shared_features_used": len(features), "external_columns": len(header), "explicit_mapping": source_for, "excluded_feature": "Source Port is absent from the processed 2018 CSV and was excluded rather than fabricated"},
        "training": {"development_rows": int(len(X)), "ambiguous_feature_signatures_removed": ambiguous, "split_rows": {s: int((split == s).sum()) for s in ("train", "validation", "test")}, "weights": weights, "threshold": frozen_threshold, "validation_operating_point": val_choice, "training_seconds": durations, "internal_2017_test": internal_test},
        "external_holdout": external,
        "limitations": ["This is cross-dataset benchmark validation, not a real enterprise capture.", "Only shared 78 features are used; a separate reduced-feature model is trained, so this does not directly validate the existing 79-feature CICIDS v4 model.", "The selected day contains several web attack labels but is still one capture day from a benchmark with documented simulation and labeling limitations.", "CSE-CIC-IDS2018 labels should not be treated as ground truth for all operational traffic."]
    }
    (REPORT_DIR / "external_cse_cic_ids2018_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (REPORT_DIR / "feature_mapping_audit.json").write_text(json.dumps({"features_used": len(features), "mapped": source_for, "missing": missing, "excluded": {"Source Port": "not present in external processed CSV; excluded from separate model"}, "external_headers": header}, indent=2), encoding="utf-8")
    print(json.dumps({"weights": weights, "threshold": frozen_threshold, "internal_2017_test": internal_test, "external_holdout": external}, indent=2))
    print("Saved:", REPORT_DIR)


if __name__ == "__main__":
    main()
