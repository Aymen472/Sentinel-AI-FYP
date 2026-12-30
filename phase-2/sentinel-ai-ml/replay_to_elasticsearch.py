import getpass
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import requests


MODEL_FILE = Path(
    "runs/cicids_known_attacks_v1/models/random_forest_binary.pkl"
)
FEATURE_FILE = Path(
    "runs/cicids_known_attacks_v1/models/feature_columns.pkl"
)
INPUT_FILE = Path("data/cicids_dev.csv")

ELASTICSEARCH_URL = "https://127.0.0.1:9200"
ELASTICSEARCH_USER = "elastic"
INDEX_NAME = "sentinel-ml-alerts"
THRESHOLD = 0.60
ROWS_TO_SEND = 100
BULK_BATCH_SIZE = 10
DEFAULT_CA_FILE = (
    Path(__file__).resolve().parents[2]
    / "phase-1" / "Sentinel AI" / "elasticsearch" / "config"
    / "certs" / "kibana" / "elasticsearch-ca.pem"
)


def ca_file():
    """The project's CA certificate. The server certificate is always
    checked against it; there is no unverified fallback."""
    path = Path(os.environ.get("ES_CA_PATH", "").strip() or DEFAULT_CA_FILE)
    if not path.is_file():
        raise FileNotFoundError(
            f"Elasticsearch CA certificate was not found: {path}. "
            "Start Phase 1 first, or set ES_CA_PATH to "
            "elasticsearch-ca.pem."
        )
    return str(path)


def main():
    if not MODEL_FILE.exists() or not FEATURE_FILE.exists():
        raise FileNotFoundError(
            "Selected CICIDS model or feature list was not found."
        )

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input CSV was not found: {INPUT_FILE}"
        )

    ca_path = ca_file()

    password = getpass.getpass(
        "Enter Elasticsearch password (input stays hidden): "
    )

    print("Loading model and reading sample flows...")
    model = joblib.load(MODEL_FILE)
    feature_columns = joblib.load(FEATURE_FILE)

    data = pd.read_csv(
        INPUT_FILE,
        nrows=ROWS_TO_SEND,
        low_memory=False,
    )
    data.columns = data.columns.str.strip()

    missing = [
        feature for feature in feature_columns
        if feature not in data.columns
    ]
    if missing:
        raise ValueError(
            "Input CSV is missing required model features: "
            + ", ".join(missing)
        )

    X = data[feature_columns].apply(
        pd.to_numeric,
        errors="coerce",
    )
    X = X.replace(
        [float("inf"), float("-inf")],
        np.nan,
    ).fillna(0)

    probabilities = model.predict_proba(X)[:, 1]
    predictions = (probabilities >= THRESHOLD).astype(int)

    now = datetime.now(timezone.utc).isoformat()
    events = []

    for index, (prediction, probability) in enumerate(
        zip(predictions, probabilities)
    ):
        row = data.iloc[index]
        label = (
            str(row["Label"]).strip()
            if "Label" in data.columns
            else "unknown"
        )

        predicted_label = "ATTACK" if prediction else "BENIGN"
        if prediction and probability >= 0.90:
            risk = "high"
        elif prediction:
            risk = "medium"
        else:
            risk = "low"

        event = {
            "@timestamp": now,
            "event": {
                "kind": "alert" if prediction else "event",
                "category": ["intrusion_detection"],
                "dataset": "cicids2017_replay",
            },
            "sentinel": {
                "model_name": "cicids_binary_random_forest",
                "model_version": "cicids_known_attacks_v1",
                "prediction": predicted_label,
                "attack_score": round(float(probability), 6),
                "threshold": THRESHOLD,
                "risk": risk,
                "source_row_number": index + 1,
                "dataset_label": label,
                "matches_dataset_label": (
                    predicted_label == (
                        "BENIGN" if label.upper() == "BENIGN"
                        else "ATTACK"
                    )
                ),
            },
        }

        # Add a few flow details to help inspect events in Kibana.
        for column, target in [
            ("Source IP", "source_ip"),
            ("Destination IP", "destination_ip"),
            ("Source Port", "source_port"),
            ("Destination Port", "destination_port"),
            ("Protocol", "protocol"),
            ("Timestamp", "dataset_timestamp"),
        ]:
            if column in data.columns:
                value = row[column]
                if pd.notna(value):
                    event["sentinel"][target] = str(value)

        events.append(event)

    session = requests.Session()
    session.auth = (ELASTICSEARCH_USER, password)
    session.verify = ca_path

    sent = 0

    for start in range(0, len(events), BULK_BATCH_SIZE):
        batch = events[start:start + BULK_BATCH_SIZE]
        lines = []

        for event in batch:
            lines.append(json.dumps({
                "index": {"_index": INDEX_NAME}
            }))
            lines.append(json.dumps(event))

        body = "\n".join(lines) + "\n"

        response = session.post(
            f"{ELASTICSEARCH_URL}/_bulk",
            data=body,
            headers={"Content-Type": "application/x-ndjson"},
            timeout=180,
        )

        if response.status_code >= 400:
            raise RuntimeError(
                f"Elasticsearch returned HTTP {response.status_code}: "
                f"{response.text[:1000]}"
            )

        result = response.json()
        if result.get("errors"):
            failures = [
                item for item in result.get("items", [])
                if "error" in item.get("index", {})
            ]
            raise RuntimeError(
                "Some events were rejected: "
                + json.dumps(failures[:3], indent=2)
            )

        sent += len(batch)
        print(f"Sent {sent} of {len(events)} prediction events")

    print()
    print("Replay upload completed.")
    print("Index:", INDEX_NAME)
    print("Events sent:", sent)
    print("Kibana data view pattern: sentinel-ml-alerts")
    print("These are replayed sample predictions, not live monitoring.")


if __name__ == "__main__":
    main()