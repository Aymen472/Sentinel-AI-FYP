"""Exporter parity harness (Phase 3, research tooling; never changes any model).

Measures, feature by feature, how closely a CANDIDATE flow exporter reproduces the REFERENCE exporter
that produced the v4 training data, on PAIRED flows (the same traffic seen by both exporters):

  * before: raw candidate values vs reference values,
  * after : candidate values passed through a per-feature correction learned ONLY on a calibration
            half of the pairs, evaluated on the other (held-out) half.

A feature 'matches' when >= MATCH_FRACTION of held-out pairs agree within a relative tolerance of
REL_TOL (or an absolute tolerance of ABS_TOL for values near zero). Only matching features are written
to the adapter's `accepted_features`; all others stay flagged as untrusted.

Paired data available on this host (2026-12-06): no packet captures, no Java runtime and no live
Python cicflowmeter install, so the live Wi-Fi exporter cannot be re-measured here. The one real pairing
available is CICIDS2017 itself extracted twice:
  reference = original CICIDS2017 extraction (data/cicids_dev.csv, the v4 training contract)
  candidate = corrected CICFlowMeter re-extraction (data/cicids2017_improved/*.csv)
matched by Flow ID + flow start minute (original local-time minute -> UTC).

Usage (Phase 2 interpreter, from the project root):
  phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\exporter_parity.py
Outputs: parity/parity_report_improved_vs_original.json, parity/adapter_config_improved.json, parity/REPORT.md
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
PROJECT = P3.parents[1]
ML = PROJECT / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(P3))
from flow_feature_map import CICIDS_FEATURES  # noqa: E402  (the 79 v4 feature names, in order)

REL_TOL = 0.01
ABS_TOL = 1e-6
MATCH_FRACTION = 0.95
SEED = 20261206

IMPROVED_TO_V4 = {
    "Src Port": "Source Port", "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets", "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets", "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length", "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count", "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size", "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk", "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk", "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate", "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward", "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}


# ----------------------------------------------------------------------------- generic harness
def agree(ref: np.ndarray, cand: np.ndarray) -> np.ndarray:
    diff = np.abs(ref - cand)
    scale = np.maximum(np.abs(ref), np.abs(cand))
    return (diff <= ABS_TOL) | (diff <= REL_TOL * scale)


def feature_stats(ref: np.ndarray, cand: np.ndarray) -> Dict[str, float]:
    ok = agree(ref, cand)
    denom = np.maximum(np.abs(ref), ABS_TOL)
    rel = np.abs(ref - cand) / denom
    return {"within_tol_fraction": float(ok.mean()), "median_rel_error": float(np.median(rel)),
            "p95_rel_error": float(np.percentile(rel, 95)), "matches": bool(ok.mean() >= MATCH_FRACTION)}


def fit_scales(ref: pd.DataFrame, cand: pd.DataFrame, features: List[str]) -> Dict[str, float]:
    """Per-feature multiplicative correction = median(ref/cand) over pairs where both are non-zero."""
    scales = {}
    for f in features:
        r, c = ref[f].to_numpy(float), cand[f].to_numpy(float)
        m = (np.abs(r) > ABS_TOL) & (np.abs(c) > ABS_TOL)
        scales[f] = float(np.median(r[m] / c[m])) if m.sum() >= 30 else 1.0
    return scales


def evaluate_pairs(ref: pd.DataFrame, cand: pd.DataFrame, features: List[str], source_time_unit: str = "us"):
    """Split pairs 50/50 (seeded); fit corrections on calibration half; report before/after on held-out half."""
    rng = np.random.default_rng(SEED)
    idx = rng.permutation(len(ref))
    cal, hold = idx[: len(idx) // 2], idx[len(idx) // 2:]
    from flow_feature_map import TIME_UNIT_FEATURES  # noqa: WPS433
    cand_u = cand.copy()
    if source_time_unit in {"s", "sec", "seconds"}:
        for f in TIME_UNIT_FEATURES:
            if f in cand_u:
                cand_u[f] = cand_u[f] * 1_000_000.0
    scales = fit_scales(ref.iloc[cal], cand_u.iloc[cal], features)
    per = {}
    for f in features:
        r = ref[f].to_numpy(float)[hold]
        before = feature_stats(r, cand[f].to_numpy(float)[hold])
        after = feature_stats(r, cand_u[f].to_numpy(float)[hold] * scales[f])
        per[f] = {"before": before, "after": after, "scale": scales[f]}
    accepted = [f for f in features if per[f]["after"]["matches"]]
    summary = {
        "pairs_total": int(len(ref)), "pairs_calibration": int(len(cal)), "pairs_held_out": int(len(hold)),
        "features": len(features),
        "features_differing_before": sum(1 for f in features if not per[f]["before"]["matches"]),
        "features_differing_after_adapter": sum(1 for f in features if not per[f]["after"]["matches"]),
        "accepted_features": len(accepted),
        "rule": f"feature matches if >= {MATCH_FRACTION:.0%} of held-out pairs agree within {REL_TOL:.0%} relative (or {ABS_TOL} absolute)",
    }
    return summary, per, scales, accepted


# ----------------------------------------------------------------------------- CICIDS pairing
def _orig_utc_minute(ts: pd.Series) -> pd.Series:
    """Original CICIDS2017 'd/m/yyyy h:mm' local (ADT, UTC-3) 12-hour clock without AM/PM.
    Capture hours were ~08:00-17:59 local, so h < 8 means PM."""
    t = pd.to_datetime(ts.astype(str).str.strip(), format="%d/%m/%Y %H:%M", errors="coerce")
    pm = t.dt.hour < 8
    t = t + pd.to_timedelta(np.where(pm, 12, 0), unit="h") + pd.Timedelta(hours=3)
    return t.dt.floor("min")


def build_cicids_pairs(max_ref_rows: Optional[int] = None):
    ref = pd.read_csv(ML / "data" / "cicids_dev.csv", low_memory=False)
    ref.columns = ref.columns.str.strip()
    if max_ref_rows:
        ref = ref.sample(n=min(max_ref_rows, len(ref)), random_state=SEED)
    ref["_min"] = _orig_utc_minute(ref["Timestamp"])
    ref = ref.dropna(subset=["_min"])
    ref["_key"] = ref["Flow ID"].astype(str) + "|" + ref["_min"].astype(str)
    ref = ref.reset_index(drop=True)
    want = set(ref["Flow ID"].astype(str))
    parts = []
    for day in ["monday", "tuesday", "wednesday", "thursday", "friday"]:
        for chunk in pd.read_csv(ML / "data" / "cicids2017_improved" / f"{day}.csv", chunksize=250_000, low_memory=False):
            chunk.columns = chunk.columns.str.strip()
            chunk = chunk[chunk["Flow ID"].astype(str).isin(want)]
            if len(chunk):
                parts.append(chunk.rename(columns=IMPROVED_TO_V4))
    cand = pd.concat(parts, ignore_index=True)
    cand["_min"] = pd.to_datetime(cand["Timestamp"], errors="coerce").dt.floor("min")
    cand["_key"] = cand["Flow ID"].astype(str) + "|" + cand["_min"].astype(str)
    num = lambda df: df[CICIDS_FEATURES].apply(pd.to_numeric, errors="coerce")  # noqa: E731
    ref_num, cand_num = num(ref), num(cand)
    groups = cand.groupby("_key").indices
    r_rows, c_rows, ambiguous = [], [], 0
    rd = np.log1p(np.abs(ref_num["Flow Duration"].to_numpy(float)))
    cd = np.log1p(np.abs(cand_num["Flow Duration"].to_numpy(float)))
    rp = ref_num["Total Fwd Packets"].to_numpy(float)
    cp = cand_num["Total Fwd Packets"].to_numpy(float)
    for i, key in enumerate(ref["_key"].to_numpy()):
        cands = groups.get(key)
        if cands is None or len(cands) == 0:
            continue
        if len(cands) > 1:
            ambiguous += 1
        cost = np.abs(cd[cands] - rd[i]) + 0.1 * np.abs(np.log1p(cp[cands]) - np.log1p(rp[i]))
        r_rows.append(i)
        c_rows.append(int(cands[int(np.argmin(cost))]))
    R = ref_num.iloc[r_rows].reset_index(drop=True)
    C = cand_num.iloc[c_rows].reset_index(drop=True)
    finite = np.isfinite(R.to_numpy()).all(axis=1) & np.isfinite(C.to_numpy()).all(axis=1)
    info = {"reference_rows": int(len(ref)), "matched_pairs": int(len(r_rows)),
            "match_rate": round(len(r_rows) / max(1, len(ref)), 4), "ambiguous_keys_resolved_by_duration": int(ambiguous),
            "nonfinite_pairs_dropped": int((~finite).sum()),
            "labels_of_matched_reference_rows": {k: int(v) for k, v in ref.iloc[r_rows]["Label"].astype(str).str.strip().value_counts().items()}}
    return R[finite].reset_index(drop=True), C[finite].reset_index(drop=True), info


def main() -> int:
    R, C, info = build_cicids_pairs()
    loose_summary, loose_per, _s, _a = evaluate_pairs(R, C, CICIDS_FEATURES, source_time_unit="us")
    # Strict view: keep only pairs whose forward AND backward packet counts are identical, i.e. pairs that
    # are almost certainly the same flow, so remaining differences are exporter semantics, not mismatches.
    same = (R["Total Fwd Packets"].to_numpy() == C["Total Fwd Packets"].to_numpy()) &            (R["Total Backward Packets"].to_numpy() == C["Total Backward Packets"].to_numpy())
    info["strict_pairs_same_packet_counts"] = int(same.sum())
    R, C = R[same].reset_index(drop=True), C[same].reset_index(drop=True)
    summary, per, scales, accepted = evaluate_pairs(R, C, CICIDS_FEATURES, source_time_unit="us")
    now = datetime.now(timezone.utc).isoformat()
    report = {
        "module": "phase3-exporter-parity", "generated_utc": now,
        "pairing": "reference = original CICIDS2017 extraction (v4 training contract, cicids_dev.csv); "
                   "candidate = corrected CICFlowMeter re-extraction (CICIDS2017_improved)",
        "pairing_info": info,
        "summary_all_matched_pairs": loose_summary,
        "summary": summary, "summary_view": "strict pairs (identical fwd/bwd packet counts); adapter accepts from this view",
        "per_feature": per, "per_feature_all_matched_pairs": {f: {"before": v["before"]} for f, v in loose_per.items()},
        "live_wifi_exporter": {
            "measured_here": False,
            "reason": "No packet captures, Java runtime or Python cicflowmeter install on this host; the 23 Nov 2026 fixture evidence is not in this folder.",
            "last_measured": "35/79 numerical fields differ (23 Nov 2026 fixture audit, as documented in docs/PROJECT_ROADMAP_STATUS.md)",
        },
    }
    (HERE / "parity_report_improved_vs_original.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    cfg = {"config_id": "improved_vs_original_cicids2017_" + now[:10], "source_time_unit": "us",
           "scales": {f: scales[f] for f in accepted}, "accepted_features": accepted,
           "evidence": "parity_report_improved_vs_original.json",
           "note": "Corrections for the corrected-CICFlowMeter exporter vs the v4 training contract. Not a live Wi-Fi config."}
    (HERE / "adapter_config_improved.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print(json.dumps({"pairing_info": info, "summary_all_matched_pairs": loose_summary, "summary_strict": summary}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
