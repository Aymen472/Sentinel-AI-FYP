"""Create a deterministic, documented synthetic insider-behavior dataset.

The dataset is for pipeline/model development only. It is not real employee data,
an external benchmark, or evidence of real-world insider-threat performance.
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd


SEED = 4216
USER_COUNT = 1000
EVENTS_PER_USER = 40
INSIDER_USER_RATE = 0.08
OUTPUT = Path("data/synthetic_insider_events_v1.csv")
METADATA = Path("data/synthetic_insider_events_v1_metadata.json")


def bounded_normal(rng, mean, std, low, high):
    return float(np.clip(rng.normal(mean, std), low, high))


def make_event(rng, user, event_no, is_insider, user_profile):
    shift, access_factor, dept = user_profile
    scenario = "legitimate"
    is_positive = False
    if is_insider and rng.random() < 0.30:
        is_positive = True
        scenario = rng.choice(
            ["off_hours_access", "bulk_exfiltration", "credential_anomaly", "privilege_misuse"],
            p=[0.24, 0.31, 0.20, 0.25],
        )

    weekend_p = 0.10 if dept != "operations" else 0.18
    is_weekend = int(rng.random() < weekend_p)
    login_hour = int(np.clip(round(rng.normal(shift, 2.2)), 5, 22))
    failed_logins = int(rng.poisson(0.35))
    db_queries = int(np.clip(rng.lognormal(np.log(22 * access_factor), 0.5), 1, 260))
    sensitive_queries = int(np.clip(rng.poisson(2.0 * access_factor), 0, 80))
    files = int(np.clip(rng.poisson(2.5 * access_factor), 0, 35))
    download_mb = float(np.clip(rng.gamma(2.0, 14 * access_factor), 0, 900))
    external_mb = float(np.clip(rng.gamma(0.7, 2.0), 0, 100))
    unique_ips = int(rng.choice([1, 2, 3], p=[0.88, 0.10, 0.02]))
    systems = int(np.clip(rng.poisson(2.5 * access_factor), 1, 20))
    duration = int(np.clip(rng.gamma(5.0, 35), 10, 900))
    privilege_changes = int(rng.random() < 0.004)
    usb_mb = float(np.clip(rng.gamma(0.5, 1.5), 0, 100))
    peer_deviation = float(np.clip(rng.beta(1.5, 10), 0, 1))

    if is_positive:
        peer_deviation = float(np.clip(rng.normal(0.72, 0.18), 0, 1))
        if scenario == "off_hours_access":
            login_hour = int(rng.choice([0, 1, 2, 3, 4, 23]))
            is_weekend = int(rng.random() < 0.45)
            systems = int(np.clip(systems + rng.integers(1, 5), 1, 20))
        elif scenario == "bulk_exfiltration":
            files = int(np.clip(files + rng.integers(8, 30), 0, 60))
            download_mb = float(np.clip(download_mb + rng.gamma(3.0, 90), 0, 2000))
            external_mb = float(np.clip(external_mb + rng.gamma(2.5, 55), 0, 1200))
            usb_mb = float(np.clip(usb_mb + rng.gamma(2.0, 45), 0, 800))
            sensitive_queries = int(np.clip(sensitive_queries + rng.integers(4, 30), 0, 150))
        elif scenario == "credential_anomaly":
            failed_logins += int(rng.poisson(5) + 2)
            unique_ips = int(np.clip(unique_ips + rng.integers(2, 6), 1, 12))
            if rng.random() < 0.45:
                login_hour = int(rng.choice([0, 1, 2, 3, 4, 23]))
        else:  # privilege misuse / unusually broad sensitive-data access
            privilege_changes += int(rng.integers(1, 4))
            sensitive_queries = int(np.clip(sensitive_queries + rng.integers(12, 60), 0, 180))
            db_queries = int(np.clip(db_queries + rng.integers(20, 100), 1, 400))
            systems = int(np.clip(systems + rng.integers(3, 10), 1, 25))

    else:
        # Some legitimate sessions are unusual (on-call work, migrations, audits).
        # This overlap prevents the synthetic labels from being a single-threshold toy.
        if rng.random() < 0.04:
            login_hour = int(rng.choice([0, 1, 2, 3, 4, 23]))
            is_weekend = int(rng.random() < 0.35)
        if rng.random() < 0.025:
            db_queries = int(np.clip(db_queries + rng.integers(70, 170), 1, 400))
            sensitive_queries = int(np.clip(sensitive_queries + rng.integers(5, 25), 0, 100))
        if rng.random() < 0.02:
            download_mb = float(np.clip(download_mb + rng.gamma(2.5, 65), 0, 1200))
            files += int(rng.integers(4, 15))

    event_day = pd.Timestamp("2026-01-01") + pd.Timedelta(days=event_no // 2)
    timestamp = event_day + pd.Timedelta(hours=login_hour, minutes=int(rng.integers(0, 60)))
    return {
        "event_id": f"SYN-{user:04d}-{event_no:03d}",
        "user_id": f"EMP-{user:04d}",
        "timestamp": timestamp.isoformat(),
        "department": dept,
        "login_hour": login_hour,
        "is_weekend": is_weekend,
        "failed_logins": failed_logins,
        "db_queries_1h": db_queries,
        "sensitive_queries_1h": sensitive_queries,
        "files_downloaded_1h": files,
        "download_volume_mb_1h": round(download_mb, 3),
        "external_upload_mb_1h": round(external_mb, 3),
        "unique_source_ips_24h": unique_ips,
        "distinct_systems_accessed_1h": systems,
        "session_duration_minutes": duration,
        "privilege_changes_24h": privilege_changes,
        "usb_copy_mb_1h": round(usb_mb, 3),
        "peer_deviation_score": round(peer_deviation, 5),
        "scenario": scenario,
        "label": "INSIDER" if is_positive else "NORMAL",
    }


def main():
    rng = np.random.default_rng(SEED)
    insider_users = set(rng.choice(USER_COUNT, size=round(USER_COUNT * INSIDER_USER_RATE), replace=False).tolist())
    records = []
    for user in range(USER_COUNT):
        dept = rng.choice(["finance", "engineering", "operations", "support"], p=[0.18, 0.38, 0.24, 0.20])
        shift = int(rng.choice([8, 9, 10, 14, 17], p=[0.22, 0.36, 0.20, 0.14, 0.08]))
        access_factor = float(np.clip(rng.lognormal(0, 0.25), 0.55, 1.8))
        profile = (shift, access_factor, dept)
        for event_no in range(EVENTS_PER_USER):
            records.append(make_event(rng, user, event_no, user in insider_users, profile))
    frame = pd.DataFrame(records).sample(frac=1, random_state=SEED).reset_index(drop=True)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(OUTPUT, index=False)
    metadata = {
        "name": "Sentinel AI Synthetic Insider Behavior v1",
        "seed": SEED,
        "rows": int(len(frame)),
        "users": int(frame["user_id"].nunique()),
        "insider_profile_users": len(insider_users),
        "events_per_user": EVENTS_PER_USER,
        "class_counts": {str(k): int(v) for k, v in frame["label"].value_counts().items()},
        "scenario_counts": {str(k): int(v) for k, v in frame["scenario"].value_counts().items()},
        "features": [c for c in frame.columns if c not in {"event_id", "user_id", "timestamp", "department", "scenario", "label"}],
        "generation_note": "Deterministic synthetic simulation with user profiles, four insider behavior scenarios, and overlapping legitimate high-activity sessions.",
        "limitations": ["Entirely synthetic; no real employee records.", "Metrics are valid only for this generated distribution and are not real-world insider-threat performance.", "Split must be grouped by user_id to prevent user leakage."],
    }
    METADATA.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Dataset: {OUTPUT.resolve()}")
    print(f"Metadata: {METADATA.resolve()}")
    print("Rows:", len(frame), "Users:", frame.user_id.nunique())
    print("Labels:", frame.label.value_counts().to_dict())
    print("Scenarios:", frame.scenario.value_counts().to_dict())


if __name__ == "__main__":
    main()
