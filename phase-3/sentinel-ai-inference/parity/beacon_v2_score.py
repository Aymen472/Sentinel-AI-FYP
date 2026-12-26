"""Per-flow beacon v2 scores for zero-day sets -> _beacon2_cache/<set>.npz (same row order as zero_day_sets.load).
Usage (Phase 2 venv): python beacon_v2_score.py SET [SET ...]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
ML = HERE.parents[2] / "phase-2" / "sentinel-ai-ml"
import beacon_v2 as B2  # noqa: E402
import zero_day_sets as Z  # noqa: E402

RUN = ML / "runs" / "beacon_v2"
CACHE = HERE / "_beacon2_cache"
CACHE.mkdir(exist_ok=True)
COLS = ["Src IP", "Dst IP", "Dst Port", "Timestamp", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
        "Total Fwd Packet", "Total Bwd packets", "Flow Duration", "Label"]


def main():
    cfg = json.loads((RUN / "beacon_v2_config.json").read_text(encoding="utf-8"))
    clf = joblib.load(RUN / "beacon_v2_hgb.pkl")
    for name in sys.argv[1:]:
        out = CACHE / f"{name}.npz"
        if out.exists():
            print("have", name)
            continue
        df = Z.load(name, usecols=lambda c: c.strip() in COLS)
        if "_file" in df.columns:  # one capture per file: channels/windows per file
            score = np.full(len(df), np.nan)
            for f in df["_file"].unique():
                i = np.flatnonzero(df["_file"].to_numpy() == f)
                nf = B2.normalise(df.iloc[i])
                F = B2.features(nf)[cfg["features"]].to_numpy(dtype="float32")
                score[i] = clf.predict_proba(F)[:, 1]
        else:
            nf = B2.normalise(df)
            F = B2.features(nf)[cfg["features"]].to_numpy(dtype="float32")
            score = clf.predict_proba(F)[:, 1]
        score = np.where(np.isfinite(B2.normalise(df)["t"].to_numpy()), score, np.nan)
        np.savez_compressed(out, score=score, op1=cfg["thresholds"]["op1"], op5=cfg["thresholds"]["op5"])
        print(name, len(df), "alerts op1", int(np.nansum(score > cfg["thresholds"]["op1"])), flush=True)


if __name__ == "__main__":
    main()
