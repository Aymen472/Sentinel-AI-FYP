"""Build explain_reference.json: per-feature MEDIAN of BENIGN rows in phase-2 data/cicids_dev.csv (read-only).
This is the 'feature absent' reference for explain_hybrid.py. No model is loaded for writing; frozen files untouched.
Also writes by_protocol: the same median per int(Protocol), for protocols with >= MIN_PROTO_ROWS benign rows."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
P2 = HERE.parents[1] / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(P2))
MIN_PROTO_ROWS = 500


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    import joblib
    features = list(joblib.load(P2 / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")["feature_columns"])
    csv = P2 / "data" / "cicids_dev.csv"
    df = pd.read_csv(csv, low_memory=False)
    df.columns = df.columns.str.strip()
    ben = df[df["Label"].astype(str).str.strip().str.upper() == "BENIGN"]
    missing = [f for f in features if f not in ben.columns]
    if missing:
        raise SystemExit(f"features missing from CSV: {missing[:5]}")
    X = ben[features].apply(pd.to_numeric, errors="coerce").replace([float("inf"), float("-inf")], pd.NA)
    med = X.median(skipna=True).fillna(0.0)
    # Protocol-matched references: the global benign median flow is UDP/DNS, so explaining a TCP alert against it
    # mostly measures "TCP vs DNS". Per-protocol medians only where there are enough benign rows to be stable.
    by_proto, by_proto_rows = {}, {}
    if "Protocol" in X.columns:
        proto = pd.to_numeric(X["Protocol"], errors="coerce")
        for p, grp in X[proto.notna()].groupby(proto[proto.notna()].astype(int)):
            if len(grp) < MIN_PROTO_ROWS:
                continue
            m = grp.median(skipna=True).fillna(med)
            by_proto[str(int(p))] = {f: float(m[f]) for f in features}
            by_proto_rows[str(int(p))] = int(len(grp))
    out = {"generated_utc": datetime.now(timezone.utc).isoformat(),
           "description": "median of BENIGN rows, phase-2 data/cicids_dev.csv",
           "source_csv": "phase-2/sentinel-ai-ml/data/cicids_dev.csv", "source_sha256": sha256(csv),
           "benign_rows": int(len(ben)), "feature_count": len(features),
           "reference": {f: float(med[f]) for f in features},
           "by_protocol_min_rows": MIN_PROTO_ROWS,
           "by_protocol_rows": by_proto_rows,
           "by_protocol": by_proto}
    (HERE / "explain_reference.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("wrote explain_reference.json from", len(ben), "benign rows; per-protocol rows:", by_proto_rows)


if __name__ == "__main__":
    main()
