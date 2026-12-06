"""Domain-adaptation trial: CICIDS2017 + CSE-CIC-IDS2018.

Split fixed before model fitting:
  train: CICIDS2017 development rows plus sampled benign/all attack rows from
         the already-reviewed CSE-CIC-IDS2018 2018-02-23 file;
  validation: the separate 2018-02-15 day, for weights/threshold only;
  final test: the previously unused 2018-03-01 day, opened only after saving
              the frozen model configuration.

The active CICIDS2017 79-feature model is never overwritten. CSE source port is
absent, so this candidate uses 78 explicitly shared features.
"""
import hashlib
import importlib.util
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score,
)
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier


ROOT = Path(__file__).resolve().parent
TRAIN_2017 = ROOT / "data" / "cicids_dev.csv"
TRAIN_2018 = ROOT / "data" / "external_cse_cic_ids2018" / "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv"
VALIDATION_2018 = ROOT / "data" / "cse_cic_2018_domain_v1" / "validation" / "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv"
TEST_2018 = ROOT / "data" / "cse_cic_2018_domain_v1" / "untouched_test" / "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
RUN = ROOT / "runs" / "cicids_domain_adapt_v1"
MODELS = RUN / "models"
REPORTS = RUN / "reports"
CHUNK = 25_000
MAX_CSE_BENIGN_PER_CHUNK = 3_000
SEED = 42
MAX_VALIDATION_FPR = 0.05


def load_feature_map():
    spec = importlib.util.spec_from_file_location("cross_eval", ROOT / "evaluate_cse_cic_2018_external.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ALIASES


def clean_features(frame, features):
    return frame[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)


def canonical_external(chunk, features, aliases):
    chunk.columns = chunk.columns.str.strip()
    chunk = chunk.loc[chunk["Label"].astype(str).str.strip().str.lower() != "label"].copy()
    source = {f: aliases.get(f, f) for f in features}
    absent = [f for f, c in source.items() if c not in chunk.columns]
    if absent:
        raise ValueError(f"External data missing mapped feature(s): {absent}")
    X = chunk[[source[f] for f in features]].copy()
    X.columns = features
    X = X.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    label_text = chunk["Label"].astype(str).str.strip()
    if label_text.str.lower().isin(["", "nan", "none"]).any():
        raise ValueError("Missing label in an external partition")
    y = (label_text.str.lower() != "benign").astype("int8").to_numpy()
    return X, y, label_text.to_numpy()


def sample_training_2018(features, aliases):
    if not TRAIN_2018.exists():
        raise FileNotFoundError(TRAIN_2018)
    X_parts, y_parts = [], []
    seen = 0
    for chunk_no, chunk in enumerate(pd.read_csv(TRAIN_2018, chunksize=CHUNK, low_memory=False)):
        Xc, yc, _ = canonical_external(chunk, features, aliases)
        benign = np.flatnonzero(yc == 0)
        attack = np.flatnonzero(yc == 1)
        rng = np.random.default_rng(SEED + chunk_no)
        if len(benign) > MAX_CSE_BENIGN_PER_CHUNK:
            benign = np.sort(rng.choice(benign, MAX_CSE_BENIGN_PER_CHUNK, replace=False))
        keep = np.concatenate([benign, attack])
        X_parts.append(Xc.iloc[keep].reset_index(drop=True))
        y_parts.append(yc[keep])
        seen += len(chunk)
    return pd.concat(X_parts, ignore_index=True), np.concatenate(y_parts), seen


def remove_duplicate_signatures(X, y):
    sig = pd.util.hash_pandas_object(X, index=False).to_numpy(dtype="uint64")
    labels = pd.DataFrame({"sig": sig, "y": y}).groupby("sig")["y"].nunique()
    ambiguous = set(labels[labels > 1].index.tolist())
    keep = ~pd.Series(sig).isin(ambiguous).to_numpy()
    X, y, sig = X.loc[keep].reset_index(drop=True), y[keep], sig[keep]
    _, first = np.unique(sig, return_index=True)
    first = np.sort(first)
    return X.iloc[first].reset_index(drop=True), y[first], len(ambiguous), len(y) - len(first)


def metrics(y, scores, threshold):
    pred = (scores >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    report = classification_report(y, pred, labels=[0, 1], target_names=["BENIGN", "ATTACK"], output_dict=True, zero_division=0)
    return {
        "rows": int(len(y)), "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "macro_f1": float(f1_score(y, pred, average="macro", zero_division=0)),
        "attack_precision": float(precision_score(y, pred, zero_division=0)),
        "attack_recall": float(recall_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "classification_report": report,
    }


def operating_point(y, scores):
    y = np.asarray(y, dtype="int8")
    normal = np.sort(scores[y == 0])
    max_fp = int(np.floor(MAX_VALIDATION_FPR * len(normal)))
    if not len(normal) or max_fp < 0:
        raise ValueError("Invalid validation class counts")
    # Lowest threshold which does not exceed the allowed validation false alarms.
    threshold = float(np.nextafter(normal[len(normal) - max_fp - 1], np.inf))
    pred = scores >= threshold
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int(((~pred) & (y == 1)).sum()); tn = int(((~pred) & (y == 0)).sum())
    m = {"false_positive_rate": fp / max(1, fp + tn), "attack_recall": tp / max(1, tp + fn),
         "accuracy": (tp + tn) / len(y), "macro_f1": .5 * (2*tp/max(1,2*tp+fp+fn) + 2*tn/max(1,2*tn+fp+fn))}
    if m["false_positive_rate"] > MAX_VALIDATION_FPR:
        raise AssertionError("Validation threshold exceeded the configured FPR cap")
    return {"threshold": threshold, **m}


def stream_probabilities(path, features, aliases, models, scaler, weights, threshold=None, excluded_signatures=None):
    labels_all = []
    scores_all = []
    cats = {}
    tp_by_cat = {}
    novel_masks = []
    for chunk in pd.read_csv(path, chunksize=CHUNK, low_memory=False):
        X, y, label_text = canonical_external(chunk, features, aliases)
        sig = pd.util.hash_pandas_object(X.astype("float64"), index=False)
        novel_masks.append(~sig.isin(excluded_signatures or set()).to_numpy())
        Z = scaler.transform(X).astype("float32")
        probs = {
            "random_forest": models["random_forest"].predict_proba(X)[:, 1],
            "xgboost": models["xgboost"].predict_proba(X)[:, 1],
            "dnn": models["dnn"].predict(Z, batch_size=2048, verbose=0).ravel(),
        }
        score = sum(weights[n] * probs[n] for n in weights)
        labels_all.append(y); scores_all.append(score.astype("float32"))
        if threshold is not None:
            pred = score >= threshold
            for label in np.unique(label_text):
                if label.strip().lower() == "benign":
                    continue
                mask = label_text == label
                cats[label] = cats.get(label, 0) + int(mask.sum())
                tp_by_cat[label] = tp_by_cat.get(label, 0) + int(pred[mask].sum())
        print(f"Scored {path.name}: {sum(len(a) for a in labels_all):,} rows", flush=True)
    y = np.concatenate(labels_all)
    score = np.concatenate(scores_all)
    return y, score, cats, tp_by_cat, np.concatenate(novel_masks)


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def wait_for_download(path, seconds=3600):
    deadline = time.time() + seconds
    while not path.exists():
        if time.time() > deadline:
            raise TimeoutError(f"Download did not finish: {path}")
        print(f"Waiting for verified download: {path.name}", flush=True)
        time.sleep(30)


def main():
    if RUN.exists():
        raise FileExistsError(f"Preserving any previous run: {RUN}")
    for path in (TRAIN_2017, TRAIN_2018):
        if not path.exists():
            raise FileNotFoundError(path)

    active = joblib.load(ROOT / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")
    features = [f for f in active["feature_columns"] if f != "Source Port"]
    aliases = load_feature_map()
    print("Loading CICIDS2017 training sample...", flush=True)
    d17 = pd.read_csv(TRAIN_2017, low_memory=False); d17.columns = d17.columns.str.strip()
    labels17 = d17["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
    X17 = clean_features(d17, features)
    y17 = (labels17 != "BENIGN").astype("int8").to_numpy()
    del d17

    print("Sampling CSE-CIC-IDS2018 Feb 23 for training only...", flush=True)
    X18, y18, cse_train_source_rows = sample_training_2018(features, aliases)
    X_train = pd.concat([X17, X18], ignore_index=True)
    y_train = np.concatenate([y17, y18])
    X_train, y_train, ambiguous, duplicate_rows = remove_duplicate_signatures(X_train, y_train)
    if len(np.unique(y_train)) != 2:
        raise ValueError("Training data must contain both labels")
    print("Training rows:", len(y_train), "class counts:", {"benign": int((y_train == 0).sum()), "attack": int((y_train == 1).sum())}, flush=True)

    print("Training RF and XGBoost...", flush=True)
    models = {
        "random_forest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=SEED, n_jobs=4),
        "xgboost": XGBClassifier(n_estimators=200, max_depth=8, learning_rate=.08, subsample=.9, colsample_bytree=.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED),
    }
    durations = {}
    for name, model in models.items():
        start = time.time(); model.fit(X_train, y_train); durations[name] = round(time.time() - start, 2)

    print("Training DNN...", flush=True)
    tf.keras.utils.set_random_seed(SEED)
    class_ids = np.unique(y_train)
    cw = compute_class_weight(class_weight="balanced", classes=class_ids, y=y_train)
    class_weights = {int(k): float(v) for k, v in zip(class_ids, cw)}
    dnn = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(len(features),)), tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.BatchNormalization(), tf.keras.layers.Dropout(.3), tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dropout(.2), tf.keras.layers.Dense(1, activation="sigmoid"),
    ])
    dnn.compile(optimizer=tf.keras.optimizers.Adam(.001), loss="binary_crossentropy", metrics=["accuracy"])
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train).astype("float32")

    wait_for_download(VALIDATION_2018)
    train_signatures = set(pd.util.hash_pandas_object(X_train.astype("float64"), index=False).tolist())
    validation_signatures = set()
    validation_overlap = 0
    print("Reading validation day only; final test path stays unopened...", flush=True)
    # Bootstrap one validation pass for DNN early stopping and all validation scores.
    yv_parts=[]; val_probs={n:[] for n in ["random_forest","xgboost","dnn"]}
    for chunk in pd.read_csv(VALIDATION_2018,chunksize=CHUNK,low_memory=False):
        Xv,yv,_=canonical_external(chunk,features,aliases)
        signatures = pd.util.hash_pandas_object(Xv.astype("float64"), index=False)
        validation_signatures.update(signatures.tolist())
        keep = ~signatures.isin(train_signatures).to_numpy()
        validation_overlap += int((~keep).sum())
        Xv, yv = Xv.iloc[keep], yv[keep]
        if not len(yv): continue
        Zv=scaler.transform(Xv).astype("float32")
        yv_parts.append(yv)
        val_probs["random_forest"].append(models["random_forest"].predict_proba(Xv)[:,1])
        val_probs["xgboost"].append(models["xgboost"].predict_proba(Xv)[:,1])
        val_probs["dnn"].append(Zv)
    # Use an explicit validation score for DNN training stop selection, while
    # keeping all 2018-02-15 rows in validation (never in gradient fitting).
    yv_all=np.concatenate(yv_parts)
    Xv_scaled=np.vstack(val_probs["dnn"]).astype("float32")
    start=time.time()
    dnn.fit(X_train_scaled,y_train,validation_data=(Xv_scaled,yv_all),epochs=30,batch_size=512,class_weight=class_weights,
            callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss",patience=4,restore_best_weights=True)],verbose=0)
    durations["dnn"]=round(time.time()-start,2)
    val_probs["dnn"]=[dnn.predict(x,batch_size=2048,verbose=0).ravel() for x in val_probs["dnn"]]
    val_p={n:np.concatenate(parts) for n,parts in val_probs.items()}

    print("Selecting weights/threshold on Feb 15 validation, with max FPR 5%...",flush=True)
    candidates=[]
    for rf_tenths in range(1,9):
        for xgb_tenths in range(1,10-rf_tenths):
            dnn_tenths=10-rf_tenths-xgb_tenths
            if dnn_tenths<1: continue
            weights={"random_forest":rf_tenths/10,"xgboost":xgb_tenths/10,"dnn":dnn_tenths/10}
            score=sum(weights[n]*val_p[n] for n in weights)
            op=operating_point(yv_all,score)
            candidates.append((op["attack_recall"],op["macro_f1"],op["accuracy"],weights,op))
    _,_,_,weights,val_op=max(candidates,key=lambda x:x[:3])
    threshold=val_op["threshold"]
    val_score = sum(weights[n]*val_p[n] for n in weights)
    normal_scores = np.sort(val_score[yv_all == 0])
    conservative_threshold = float(np.nextafter(normal_scores[len(normal_scores)-int(.001*len(normal_scores))-1], np.inf))

    MODELS.mkdir(parents=True); REPORTS.mkdir(parents=True)
    for name in ["random_forest","xgboost"]: joblib.dump(models[name],MODELS/f"{name}.pkl")
    dnn.save(MODELS/"dnn.keras"); joblib.dump(scaler,MODELS/"dnn_scaler.pkl")
    config={"conservative_threshold":conservative_threshold,"conservative_validation_fpr_cap":0.001,"features":features,"weights":weights,"threshold":threshold,"validation_fpr_cap":MAX_VALIDATION_FPR,
            "train_files":[str(TRAIN_2017.relative_to(ROOT)),str(TRAIN_2018.relative_to(ROOT))],
            "validation_file":str(VALIDATION_2018.relative_to(ROOT)),"test_file":str(TEST_2018.relative_to(ROOT)),
            "source_port_excluded":True,"selection_data":"CSE-CIC-IDS2018 2018-02-15 validation day only; DNN early stopping also uses this day"}
    cfgpath=MODELS/"domain_adapt_config.json"
    cfgpath.write_text(json.dumps(config,indent=2),encoding="utf-8")
    joblib.dump({"features":features,"weights":weights,"threshold":threshold},MODELS/"domain_adapt_config.pkl")

    train_2018_hash=sha256_file(TRAIN_2018)
    validation_hash=sha256_file(VALIDATION_2018)
    val_metrics=metrics(yv_all,sum(weights[n]*val_p[n] for n in weights),threshold)
    # The final test file is first read only after the frozen config/artifacts
    # have been saved and the validation decision has been fixed.
    print("Frozen config saved. Opening untouched March 1 final test now...",flush=True)
    wait_for_download(TEST_2018)
    if TEST_2018.stat().st_size!=107842858:
        raise ValueError("Unexpected final test file size")
    ytest,stest,cats,detected,novel=stream_probabilities(TEST_2018,features,aliases,models|{"dnn":dnn},scaler,weights,threshold,train_signatures | validation_signatures)
    test_metrics=metrics(ytest,stest,threshold)
    conservative_test_metrics=metrics(ytest,stest,conservative_threshold)
    overlap_audit = {"validation_rows_matching_training": validation_overlap,
                     "test_rows_matching_training_or_validation": int((~novel).sum()),
                     "test_novel_signature_rows": int(novel.sum()),
                     "test_novel_signature_metrics": metrics(ytest[novel], stest[novel], threshold) if novel.any() else None}

    test_metrics["label_counts"]={str(k):int(v) for k,v in pd.Series(ytest).value_counts().sort_index().items()}
    test_metrics["attack_category_recall"]={k:{"support":v,"detected":detected[k],"recall":detected[k]/v} for k,v in cats.items()}
    test_metrics["file_sha256"]=sha256_file(TEST_2018)
    report={
      "protocol":"CICIDS2017 development sample plus deterministic benign sampling/all attacks from CSE-CIC-IDS2018 2018-02-23 train set; exact 78-feature signatures deduplicated. RF/XGB/DNN fit on training only. Weights/threshold selected on the separate 2018-02-15 validation day; final 2018-03-01 file was opened only after frozen artifacts were saved.",
      "conservative_operating_point":{"validation_fpr_cap":0.001,"threshold":conservative_threshold,
                                      "validation_metrics":metrics(yv_all,val_score,conservative_threshold),
                                      "test_metrics":conservative_test_metrics},
      "overlap_audit":overlap_audit,
      "active_model_changed":False,"feature_count":len(features),"source_port_excluded":True,
      "training":{"cicids2017_rows":int(len(y17)),"cse_2018_source_rows":int(cse_train_source_rows),"cse_2018_sampled_rows":int(len(y18)),
                  "cse_2018_sampled_label_counts":{"benign":int((y18==0).sum()),"attack":int((y18==1).sum())},
                  "combined_rows_after_signature_filter":int(len(y_train)),"training_class_counts":{"benign":int((y_train==0).sum()),"attack":int((y_train==1).sum())},
                  "ambiguous_signatures_removed":int(ambiguous),"duplicate_rows_removed":int(duplicate_rows),
                  "cse_train_file_sha256":train_2018_hash,"training_seconds":durations},
      "validation":{"dataset":"CSE-CIC-IDS2018 Thursday 2018-02-15","rows":int(len(yv_all)),"file_sha256":validation_hash,
                    "weights":weights,"threshold":threshold,"max_fpr_constraint":MAX_VALIDATION_FPR,"metrics":val_metrics},
      "untouched_test":{"dataset":"CSE-CIC-IDS2018 Thursday 2018-03-01","metrics":test_metrics,
                        "targets":{"accuracy_at_least_0_92_met":test_metrics['accuracy']>=.92,
                                   "fpr_below_0_05_met":test_metrics['false_positive_rate']<.05}},
      "limitation":"One held-out day is a stronger temporal test within this public benchmark, not a real enterprise capture. The Feb 23 file was previously examined and is treated only as training data in this new run; it is not reported as test evidence.",
    }
    out=REPORTS/"domain_adaptation_results.json"
    out.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps({"validation":report["validation"],"untouched_test":report["untouched_test"],"saved_report":str(out)},indent=2),flush=True)


if __name__=="__main__":main()
