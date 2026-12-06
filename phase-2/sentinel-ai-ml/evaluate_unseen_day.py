import hashlib
import json
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "AI Sentinal" / "data" / "cleaned_combined.csv"
OUTPUT = ROOT / "runs" / "cicids_day_holdout_v1"

CHUNK_SIZE = 50000
MAX_TRAIN_PER_CLASS = 100000
SEED = 42

# These settings are fixed before examining Friday's new results.
THRESHOLDS = [0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95]
TRAIN_DATES = {"2017-07-03", "2017-07-04", "2017-07-05"}
VALIDATION_DATES = {"2017-07-06"}
TEST_DATES = {"2017-07-07"}
EXPECTED_DATES = TRAIN_DATES | VALIDATION_DATES | TEST_DATES

EXCLUDE = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Fwd Header Length.1",
}


def source_hash(path):
    result = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def read_partition(dates, features, stats):
    for chunk in pd.read_csv(
        SOURCE,
        chunksize=CHUNK_SIZE,
        low_memory=False,
    ):
        chunk.columns = chunk.columns.str.strip()

        # Source dates were audited as day/month/year.
        date_text = (
            chunk["Timestamp"]
            .astype(str)
            .str.strip()
            .str.split()
            .str[0]
        )
        parsed = pd.to_datetime(
            date_text,
            format="%d/%m/%Y",
            errors="coerce",
        )
        if parsed.isna().any():
            raise ValueError("Unparseable source date found.")

        date_strings = parsed.dt.strftime("%Y-%m-%d")
        unexpected = set(date_strings.unique()) - EXPECTED_DATES
        if unexpected:
            raise ValueError(f"Unexpected dates: {unexpected}")

        part = chunk.loc[date_strings.isin(dates)].copy()
        if part.empty:
            continue

        labels = (
            part["Label"]
            .astype(str)
            .str.strip()
            .str.replace("\x96", "-", regex=False)
        )
        if labels.isin(["", "nan", "None"]).any():
            raise ValueError("Missing label found.")

        flow_ids = part["Flow ID"].astype(str).str.strip()
        if flow_ids.isin(["", "nan", "None"]).any():
            raise ValueError("Missing Flow ID found.")

        values = part[features].apply(pd.to_numeric, errors="raise")
        array = values.to_numpy(dtype=np.float64)

        if not np.isfinite(array).all():
            raise ValueError("Missing or infinite numeric value found.")

        # Normalize positive/negative zero for duplicate checking.
        array[array == 0] = 0.0

        stats["source_rows"] += len(part)
        yield array, labels.to_numpy(), flow_ids.to_numpy()


def filter_partition(db, stage, array, labels, flows, stats):
    keep = []

    for index, (row, label, flow) in enumerate(
        zip(array, labels, flows)
    ):
        feature_key = hashlib.sha256(
            row.astype("<f8", copy=False).tobytes()
        ).digest()
        flow_key = hashlib.sha256(flow.encode("utf-8")).digest()

        prior_feature = db.execute(
            "SELECT stage FROM feature_keys WHERE key=?",
            (feature_key,),
        ).fetchone()
        prior_flow = db.execute(
            "SELECT stage FROM flow_keys WHERE key=?",
            (flow_key,),
        ).fetchone()

        db.execute(
            "INSERT OR IGNORE INTO feature_keys VALUES (?, ?)",
            (feature_key, stage),
        )
        db.execute(
            "INSERT OR IGNORE INTO flow_keys VALUES (?, ?)",
            (flow_key, stage),
        )

        # Earlier partitions always take precedence.
        if prior_feature is not None:
            if prior_feature[0] < stage:
                stats["feature_overlap_with_earlier_partition"] += 1
            else:
                stats["duplicate_features_within_partition"] += 1
            continue

        if prior_flow is not None and prior_flow[0] < stage:
            stats["flow_overlap_with_earlier_partition"] += 1
            continue

        keep.append(index)

    db.commit()
    stats["retained_rows"] += len(keep)

    indices = np.asarray(keep, dtype=int)
    return array[indices], labels[indices]


def metrics(matrix):
    tn, fp, fn, tp = [int(v) for v in matrix.ravel()]

    def divide(a, b):
        return a / b if b else 0.0

    recall = divide(tp, tp + fn)
    specificity = divide(tn, tn + fp)
    attack_f1 = divide(2 * tp, 2 * tp + fp + fn)
    normal_f1 = divide(2 * tn, 2 * tn + fp + fn)

    return {
        "rows": tn + fp + fn + tp,
        "accuracy": divide(tn + tp, tn + fp + fn + tp),
        "balanced_accuracy": (recall + specificity) / 2,
        "macro_f1": (attack_f1 + normal_f1) / 2,
        "attack_precision": divide(tp, tp + fp),
        "attack_recall": recall,
        "false_positive_rate": divide(fp, fp + tn),
        "false_negative_rate": divide(fn, fn + tp),
        "false_alerts_per_1000_normal_flows": 1000 * divide(fp, fp + tn),
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp,
    }


def evaluate(db, model, features, dates, stage, thresholds):
    stats = Counter()
    matrices = {
        threshold: np.zeros((2, 2), dtype=np.int64)
        for threshold in thresholds
    }
    label_counts = Counter()
    detected_counts = Counter()
    prediction_seconds = 0.0

    for array, labels, flows in read_partition(dates, features, stats):
        array, labels = filter_partition(
            db, stage, array, labels, flows, stats
        )
        if not len(array):
            continue

        target = (labels != "BENIGN").astype(int)
        frame = pd.DataFrame(array, columns=features)

        start = time.perf_counter()
        probabilities = model.predict_proba(frame)[:, 1]
        prediction_seconds += time.perf_counter() - start

        for threshold in thresholds:
            predictions = (probabilities >= threshold).astype(int)
            matrices[threshold] += confusion_matrix(
                target, predictions, labels=[0, 1]
            )

        label_counts.update(labels.tolist())

        # For test evaluation, there is one frozen threshold.
        if len(thresholds) == 1:
            predictions = (
                probabilities >= thresholds[0]
            ).astype(int)
            for label in np.unique(labels):
                if label != "BENIGN":
                    detected_counts[label] += int(
                        predictions[labels == label].sum()
                    )

        print(
            f"Stage {stage}: read {stats['source_rows']:,}, "
            f"retained {stats['retained_rows']:,}",
            flush=True,
        )

    if not stats["retained_rows"]:
        raise ValueError("Partition is empty after overlap filtering.")

    results = []
    for threshold in thresholds:
        result = metrics(matrices[threshold])
        result["threshold"] = threshold
        results.append(result)

    return {
        "filter_counts": dict(stats),
        "label_counts": dict(label_counts),
        "results": results,
        "attack_detection_by_category": {
            label: {
                "support": count,
                "detected": detected_counts[label],
                "recall": detected_counts[label] / count,
            }
            for label, count in label_counts.items()
            if label != "BENIGN" and len(thresholds) == 1
        },
        "batch_prediction_seconds": prediction_seconds,
        "batch_throughput_rows_per_second": (
            stats["retained_rows"] / prediction_seconds
            if prediction_seconds else None
        ),
    }


def main():
    if not SOURCE.exists():
        raise FileNotFoundError(SOURCE)

    if OUTPUT.exists():
        raise FileExistsError(
            f"Run folder already exists: {OUTPUT}\n"
            "Keep the existing results. Use a different run folder "
            "only if a documented rerun is needed."
        )

    OUTPUT.mkdir(parents=True)

    header = pd.read_csv(SOURCE, nrows=0).columns.str.strip()
    features = [column for column in header if column not in EXCLUDE]

    print("Recording dataset fingerprint...", flush=True)
    fingerprint = source_hash(SOURCE)

    rng = np.random.default_rng(SEED)
    buffers = {}
    training_stats = Counter()
    training_labels = Counter()

    with tempfile.TemporaryDirectory(
        prefix="duplicate_check_", dir=OUTPUT
    ) as temporary:
        db = sqlite3.connect(
            str(Path(temporary) / "keys.sqlite")
        )
        try:
            db.execute("PRAGMA cache_size=-32768")
            db.execute(
                "CREATE TABLE feature_keys "
                "(key BLOB PRIMARY KEY, stage INTEGER) WITHOUT ROWID"
            )
            db.execute(
                "CREATE TABLE flow_keys "
                "(key BLOB PRIMARY KEY, stage INTEGER) WITHOUT ROWID"
            )

            print("Preparing training data from 3–5 July...", flush=True)

            for array, labels, flows in read_partition(
                TRAIN_DATES, features, training_stats
            ):
                array, labels = filter_partition(
                    db, 0, array, labels, flows, training_stats
                )
                if not len(array):
                    continue

                training_labels.update(labels.tolist())
                target = (labels != "BENIGN").astype(int)

                for category in (0, 1):
                    selected = array[target == category]
                    if not len(selected):
                        continue

                    priorities = rng.random(len(selected))

                    if category in buffers:
                        old_array, old_priorities = buffers[category]
                        selected = np.vstack([old_array, selected])
                        priorities = np.concatenate(
                            [old_priorities, priorities]
                        )

                    if len(selected) > MAX_TRAIN_PER_CLASS:
                        keep = np.argpartition(
                            priorities, MAX_TRAIN_PER_CLASS - 1
                        )[:MAX_TRAIN_PER_CLASS]
                        selected = selected[keep]
                        priorities = priorities[keep]

                    buffers[category] = (selected, priorities)

                print(
                    f"Training source rows: "
                    f"{training_stats['source_rows']:,}",
                    flush=True,
                )

            if set(buffers) != {0, 1}:
                raise ValueError("Training requires normal and attack rows.")

            training_array = np.vstack([
                buffers[0][0], buffers[1][0]
            ])
            training_target = np.concatenate([
                np.zeros(len(buffers[0][0]), dtype=int),
                np.ones(len(buffers[1][0]), dtype=int),
            ])
            order = rng.permutation(len(training_target))
            training_frame = pd.DataFrame(
                training_array[order], columns=features
            )
            training_target = training_target[order]

            print("Training rows:", len(training_target), flush=True)

            model = RandomForestClassifier(
                n_estimators=100,
                class_weight="balanced",
                random_state=SEED,
                n_jobs=4,
            )

            start = time.perf_counter()
            model.fit(training_frame, training_target)
            training_seconds = time.perf_counter() - start

            print("Selecting threshold using 6 July...", flush=True)
            validation = evaluate(
                db, model, features,
                VALIDATION_DATES, 1, THRESHOLDS,
            )

            chosen = max(
                validation["results"],
                key=lambda result: (
                    result["macro_f1"],
                    result["attack_recall"],
                    -result["false_positive_rate"],
                ),
            )
            threshold = chosen["threshold"]
            print("Validation-selected threshold:", threshold, flush=True)

            model_path = OUTPUT / "random_forest_binary.pkl"
            joblib.dump(model, model_path)

            manifest = {
                "status": "experimental_day_holdout",
                "source": str(SOURCE),
                "source_sha256": fingerprint,
                "train_dates": sorted(TRAIN_DATES),
                "validation_dates": sorted(VALIDATION_DATES),
                "test_dates": sorted(TEST_DATES),
                "features": features,
                "classes": {"0": "BENIGN", "1": "ATTACK"},
                "threshold": threshold,
                "prediction_rule": "attack_probability >= threshold",
                "seed": SEED,
                "max_training_rows_per_binary_class": MAX_TRAIN_PER_CLASS,
                "model_file": model_path.name,
                "model_sha256": source_hash(model_path),
                "python": platform.python_version(),
                "numpy": np.__version__,
                "pandas": pd.__version__,
                "scikit_learn": sklearn.__version__,
            }
            (OUTPUT / "manifest.json").write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )

            print("Evaluating 7 July with frozen threshold...", flush=True)
            test = evaluate(
                db, model, features,
                TEST_DATES, 2, [threshold],
            )

            report = {
                "protocol": (
                    "Retrospective chronological binary evaluation. "
                    "Matching Flow IDs and feature vectors are excluded "
                    "from later partitions. Earlier full-data experiments "
                    "mean this is not a pristine external benchmark."
                ),
                "training_filter_counts": dict(training_stats),
                "training_source_labels": dict(training_labels),
                "training_sample_rows": len(training_target),
                "training_seconds": training_seconds,
                "validation": validation,
                "test": test,
                "limitations": [
                    "Friday attack categories differ from earlier days.",
                    "The source was cleaned before this experiment.",
                    "Global feature importance is not a per-alert explanation.",
                    "Probability scores are not calibrated probabilities.",
                    "Do not tune this run using Friday test results.",
                ],
            }
            (OUTPUT / "report.json").write_text(
                json.dumps(report, indent=2), encoding="utf-8"
            )

            frozen = subprocess.check_output(
                [sys.executable, "-m", "pip", "freeze"],
                text=True,
            )
            (OUTPUT / "requirements-lock.txt").write_text(
                frozen, encoding="utf-8"
            )

            print("\nFriday test results")
            print(json.dumps(test["results"][0], indent=2))
            print("\nSaved run:", OUTPUT)
        finally:
            db.close()


if __name__ == "__main__":
    main()