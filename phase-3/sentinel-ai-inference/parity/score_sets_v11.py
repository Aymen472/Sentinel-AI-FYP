"""Per-flow v11 scores (v11j live, v11n, v11u) for the zero-day study sets, saved for zero_day_table.py.

Context features are computed over the whole flow stream of the set (one CICIDS day, one owner capture), and per host
pcap for CSE-CIC-IDS2018 (each pcap is what one sensor on that host would see). Same scoring code as lab_rescore.py.
Output: _v11_cache/<set>__<model>.npz with score (NaN = not scorable) and threshold(s).
Usage (Phase 2 venv): python score_sets_v11.py SET [SET ...]
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
for p in (P3, HERE, ML):
    sys.path.insert(0, str(p))
from exporter_parity import IMPROVED_TO_V4  # noqa: E402
from v11_shadow import V11Shadow  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from lab_rescore import v11_scores  # noqa: E402

CACHE = HERE / "_v11_cache"
CACHE.mkdir(exist_ok=True)
MODELS = {"v11j": (ML / "runs" / "cicids_v11j_live" / "bundle_all", None),
          "v11n": (ML / "runs" / "cicids_v11n_live" / "bundle_monthu", "op1"),
          "v11u": (ML / "runs" / "cicids_v11u_live" / "bundle_monthu_local", "op1"),
          "v11m": (ML / "runs" / "cicids_v11m_live" / "bundle_monthu_multi", "op1")}


def context(df):
    ts = df["_t"].dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    s, d = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(df["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(df["Destination Port"], errors="coerce").fillna(0).to_numpy()
    return np.hstack([V7.context_features(s, d, sp, dp, ts), V9.dst_context(s, d, dp, ts)])


def main():
    want = [m for m in MODELS if (MODELS[m][0] / "v11_config.json").exists()]
    for name in sys.argv[1:]:
        df = Z.load(name).rename(columns=IMPROVED_TO_V4)
        if "_file" in df.columns:
            ctx = np.zeros((len(df), 0))
            parts = [(np.flatnonzero(df["_file"].to_numpy() == f), context(df[df["_file"] == f]))
                     for f in pd.unique(df["_file"])]
            ctx = np.zeros((len(df), parts[0][1].shape[1]), dtype="float32")
            for idx, c in parts:
                ctx[idx] = c
        else:
            ctx = context(df)
        for m in want:
            out = CACHE / f"{name}__{m}.npz"
            if out.exists():
                print("have", out.name, flush=True)
                continue
            folder, op = MODELS[m]
            sh = V11Shadow(folder, op)
            s = v11_scores(df, ctx, sh)
            thr = {k: float(v) for k, v in sh.cfg["thresholds"].items()} if hasattr(sh, "cfg") else {}
            np.savez_compressed(out, score=s, threshold=sh.threshold, op=sh.op, thresholds=str(thr))
            print(name, m, sh.op, round(sh.threshold, 5), "alerts", int(np.nansum(s >= sh.threshold)), "of", len(s),
                  flush=True)


if __name__ == "__main__":
    main()
