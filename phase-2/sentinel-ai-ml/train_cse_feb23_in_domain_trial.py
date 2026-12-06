"""Exploratory in-domain CSE-CIC-IDS2018 Feb 23 trial.

This is a development-only grouped-signature split from one already-reviewed
daily file. It is not independent external benchmark evidence.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, balanced_accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "data" / "external_cse_cic_ids2018" / "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv"
OUT = ROOT / "runs" / "cse_feb23_in_domain_trial_v2"
SEED = 2026
MAX_BENIGN = 60_000
CHUNK = 25_000
FPR_CAP = 0.05


def aliases():
    spec = importlib.util.spec_from_file_location("external_eval", ROOT / "evaluate_cse_cic_2018_external.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ALIASES


def canonical(chunk, features, alias_map):
    chunk.columns = chunk.columns.str.strip()
    names = [alias_map.get(f, f) for f in features]
    missing = [n for n in names if n not in chunk.columns]
    if missing:
        raise ValueError(f"Missing CSE columns: {missing}")
    X = chunk[names].copy()
    X.columns = features
    X = X.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    raw_label = chunk["Label"].astype(str).str.strip()
    y = (raw_label.str.lower() != "benign").astype("int8").to_numpy()
    return X, y, raw_label.to_numpy()


def load_sample(features, alias_map):
    benign_parts, attack_parts, attack_labels = [], [], []
    benign_total = attacks_total = 0
    for i, chunk in enumerate(pd.read_csv(SOURCE, chunksize=CHUNK, low_memory=False)):
        X, y, label = canonical(chunk, features, alias_map)
        ai = np.flatnonzero(y == 1)
        bi = np.flatnonzero(y == 0)
        attacks_total += len(ai)
        benign_total += len(bi)
        if len(ai):
            attack_parts.append(X.iloc[ai].reset_index(drop=True))
            attack_labels.extend(label[ai].tolist())
        if len(bi):
            rng = np.random.default_rng(SEED + i)
            take = min(len(bi), max(0, MAX_BENIGN - sum(len(a) for a in benign_parts)))
            if take:
                chosen = np.sort(rng.choice(bi, take, replace=False)) if take < len(bi) else bi
                benign_parts.append(X.iloc[chosen].reset_index(drop=True))
        print(f"Read {min((i+1)*CHUNK, benign_total+attacks_total):,} source rows; attacks seen {attacks_total:,}", flush=True)
    Xb = pd.concat(benign_parts, ignore_index=True)
    Xa = pd.concat(attack_parts, ignore_index=True)
    X = pd.concat([Xb, Xa], ignore_index=True)
    y = np.r_[np.zeros(len(Xb), dtype="int8"), np.ones(len(Xa), dtype="int8")]
    labels = np.array(["BENIGN"] * len(Xb) + attack_labels, dtype=object)
    return X, y, labels, benign_total, attacks_total


def grouped_deduplicate(X, y, labels):
    sig = pd.util.hash_pandas_object(X, index=False).to_numpy(dtype="uint64")
    tmp = pd.DataFrame({"sig": sig, "y": y})
    ambiguous = set(tmp.groupby("sig")["y"].nunique().loc[lambda s: s > 1].index.tolist())
    keep = ~pd.Series(sig).isin(ambiguous).to_numpy()
    X, y, labels, sig = X.loc[keep].reset_index(drop=True), y[keep], labels[keep], sig[keep]
    _, first = np.unique(sig, return_index=True)
    first = np.sort(first)
    removed = len(y) - len(first)
    return X.iloc[first].reset_index(drop=True), y[first], labels[first], len(ambiguous), removed


def metrics(y, score, threshold):
    pred = (score >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "rows": int(len(y)), "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "macro_f1": float(f1_score(y, pred, average="macro", zero_division=0)),
        "attack_precision": float(precision_score(y, pred, zero_division=0)),
        "attack_recall": float(recall_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def choose_threshold(y, scores):
    benign = np.sort(scores[y == 0])
    max_fp = int(np.floor(FPR_CAP * len(benign)))
    threshold = float(np.nextafter(benign[len(benign) - max_fp - 1], np.inf))
    return threshold, metrics(y, scores, threshold)


def main():
    if OUT.exists():
        raise FileExistsError(f"Preserving prior run: {OUT}")
    active = joblib.load(ROOT / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")
    features = [f for f in active["feature_columns"] if f != "Source Port"]
    X, y, labels, source_benign, source_attacks = load_sample(features, aliases())
    X, y, labels, ambiguous, duplicates = grouped_deduplicate(X, y, labels)
    indices = np.arange(len(y))
    train_idx, rest_idx = train_test_split(indices, test_size=.30, random_state=SEED, stratify=y)
    val_idx, test_idx = train_test_split(rest_idx, test_size=.50, random_state=SEED+1, stratify=y[rest_idx])
    Xtr, ytr = X.iloc[train_idx], y[train_idx]
    Xv, yv = X.iloc[val_idx], y[val_idx]
    Xt, yt = X.iloc[test_idx], y[test_idx]
    print("Grouped split sizes:", len(train_idx), len(val_idx), len(test_idx), flush=True)
    print("Split class counts:", {k: {"benign": int((yy==0).sum()), "attack": int((yy==1).sum())} for k,yy in [("train",ytr),("validation",yv),("test",yt)]}, flush=True)

    models = {
        "rf": RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=SEED, n_jobs=4),
        "xgb": XGBClassifier(n_estimators=250, max_depth=7, learning_rate=.06, subsample=.9, colsample_bytree=.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED),
    }
    for name, model in models.items():
        print("Fitting", name, flush=True); model.fit(Xtr, ytr)
    scaler = StandardScaler()
    Ztr = scaler.fit_transform(Xtr).astype("float32")
    Zv = scaler.transform(Xv).astype("float32")
    tf.keras.utils.set_random_seed(SEED)
    classes = np.unique(ytr)
    cw = compute_class_weight(class_weight="balanced", classes=classes, y=ytr)
    dnn = tf.keras.Sequential([tf.keras.layers.Input(shape=(len(features),)), tf.keras.layers.Dense(128, activation="relu"), tf.keras.layers.BatchNormalization(), tf.keras.layers.Dropout(.3), tf.keras.layers.Dense(64, activation="relu"), tf.keras.layers.Dropout(.2), tf.keras.layers.Dense(1, activation="sigmoid")])
    dnn.compile(optimizer=tf.keras.optimizers.Adam(.001), loss="binary_crossentropy")
    print("Fitting DNN", flush=True)
    dnn.fit(Ztr, ytr, validation_data=(Zv, yv), epochs=30, batch_size=512, class_weight={int(k):float(v) for k,v in zip(classes,cw)}, callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss",patience=4,restore_best_weights=True)], verbose=0)
    pv = {"rf": models["rf"].predict_proba(Xv)[:,1], "xgb": models["xgb"].predict_proba(Xv)[:,1], "dnn": dnn.predict(Zv,batch_size=2048,verbose=0).ravel()}
    candidates=[]
    for rw in range(1,9):
        for xw in range(1,10-rw):
            dw=10-rw-xw
            if dw < 1: continue
            w={"rf":rw/10,"xgb":xw/10,"dnn":dw/10}
            s=sum(w[k]*pv[k] for k in w)
            th, vm=choose_threshold(yv,s)
            candidates.append((vm["attack_recall"],vm["macro_f1"],vm["accuracy"],w,th,vm))
    _,_,_,weights,threshold,val_metrics=max(candidates,key=lambda z:z[:3])
    st={"rf":models["rf"].predict_proba(Xt)[:,1],"xgb":models["xgb"].predict_proba(Xt)[:,1],"dnn":dnn.predict(scaler.transform(Xt).astype("float32"),batch_size=2048,verbose=0).ravel()}
    score=sum(weights[k]*st[k] for k in weights)
    test_metrics=metrics(yt,score,threshold)
    validation_score=sum(weights[k]*pv[k] for k in weights)
    normal_scores=np.sort(validation_score[yv==0])
    threshold_sweep=[]
    for cap in (0.05,0.02,0.01,0.005,0.001):
        allowed=int(np.floor(cap*len(normal_scores)))
        th=float(np.nextafter(normal_scores[len(normal_scores)-allowed-1],np.inf))
        row=metrics(yt,score,th)
        expected_fp=row["false_positive_rate"]*source_benign
        expected_tp=row["attack_recall"]*source_attacks
        row.update({"validation_fpr_cap":cap,"threshold":th,"estimated_false_alarms_on_source_day":round(expected_fp),"estimated_alert_precision_at_source_prevalence":expected_tp/(expected_tp+expected_fp) if expected_tp+expected_fp else 0.0})
        threshold_sweep.append(row)
    family={}
    for label in sorted(set(labels[test_idx])):
        if label.lower()=="benign": continue
        mask=labels[test_idx]==label
        family[label]={"support":int(mask.sum()),"detected":int((score[mask]>=threshold).sum()),"recall":float((score[mask]>=threshold).mean())}
    test_metrics["attack_family_recall"]=family
    source_fpr=test_metrics["false_positive_rate"]
    source_recall=test_metrics["attack_recall"]
    projected_fp=source_fpr*source_benign
    projected_tp=source_recall*source_attacks
    prevalence_adjusted_accuracy=1-(projected_fp+source_attacks*(1-source_recall))/(source_benign+source_attacks)
    projected_precision=projected_tp/(projected_tp+projected_fp) if projected_tp+projected_fp else 0.0
    OUT.mkdir(parents=True)
    (OUT/"results.json").write_text(json.dumps({
        "protocol":"Exploratory 70/15/15 stratified split of one previously reviewed CSE-CIC-IDS2018 Feb 23 file after removing ambiguous and duplicate 78-feature signatures. Split is signature-disjoint, not day/source-disjoint.",
        "independent_external_evidence":False,"active_model_changed":False,"features":len(features),
        "source_rows":{"benign":source_benign,"attacks":source_attacks},"sampled_rows":len(y)+ambiguous+duplicates,
        "unique_signature_rows":len(y),"ambiguous_signatures_removed":ambiguous,"duplicate_rows_removed":duplicates,
        "threshold":threshold,"weights":weights,"validation_metrics":val_metrics,"heldout_signature_metrics":test_metrics,
        "prevalence_adjusted_projection":{"estimated_false_alarms_on_source_day":round(projected_fp),"estimated_detected_attacks_on_source_day":round(projected_tp),"estimated_alert_precision":projected_precision,"estimated_accuracy":prevalence_adjusted_accuracy,"assumption":"Holdout signature-level FPR/recall transfer to the full day's class prevalence; approximate, not a full-file scored result."},
        "threshold_sweep":threshold_sweep,
        "targets":{"sampled_holdout_accuracy_at_least_0_92_met":test_metrics["accuracy"]>=.92,"sampled_holdout_fpr_below_0_05_met":test_metrics["false_positive_rate"]<.05,"prevalence_adjusted_accuracy_at_least_0_92_met":prevalence_adjusted_accuracy>=.92},
        "caveat":"This file was already evaluated during earlier cross-dataset work. The random signature split is development-only, and must not be presented as an untouched benchmark or real-traffic performance claim."
    },indent=2),encoding="utf-8")
    joblib.dump(models["rf"],OUT/"random_forest.pkl")
    joblib.dump(models["xgb"],OUT/"xgboost.pkl")
    joblib.dump(scaler,OUT/"dnn_scaler.pkl")
    dnn.save(OUT/"dnn.keras")
    (OUT/"frozen_config.json").write_text(json.dumps({"features":features,"weights":weights,"threshold":threshold,"fpr_cap":FPR_CAP},indent=2),encoding="utf-8")
    print(json.dumps({"weights":weights,"threshold":threshold,"validation":val_metrics,"heldout_signature_test":test_metrics,"targets":test_metrics["accuracy"]>=.92 and test_metrics["false_positive_rate"]<.05,"report":str(OUT/"results.json")},indent=2),flush=True)


if __name__ == "__main__":
    main()
