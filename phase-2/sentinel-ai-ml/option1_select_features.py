"""Option 1, step 1 - robust feature selection (RESEARCH ONLY; nothing deployed; v4/v5/Phase 4 untouched).

Rule (declared here BEFORE the statistics were computed; thresholds live in option1_lib):
  1. Candidate pool = v5's 72 features minus a-priori excluded categories (timing/IAT/duration, rates, bulk, subflow,
     capture-specific; see option1_lib.EXCLUDED_CATEGORIES) + derived ratio features + zero-payload indicators.
  2. Two distribution-level shift measures on BENIGN rows only (no attack label is used anywhere in this step):
       ks_extractor = KS(original CICFlowMeter 2017 [cicids_dev.csv]  vs  corrected CICFlowMeter 2017)
                      -> same network and period, different extractor build
       ks_year      = KS(corrected 2017, equal rows per day  vs  CSE-CIC-IDS2018, equal rows per day)
                      -> network + year + extractor shift that a cross-year model has to survive
     (informational: ks_network_same_extractor = KS(original 2017 vs 2018), both CICFlowMeter-V3.)
     KS is invariant to monotone transforms, so it is computed on raw values.
  3. Keep a feature iff ks_extractor <= 0.25 AND ks_year <= 0.30; drop constant features; top up to 10 features by
     smallest max(ks) if fewer pass.
  Row-level agreement from the Phase 3 parity study (strict same-flow pairs) is reported next to each raw feature.
Limitation: the 2018 benign rows used here include the days later held out in leave-one-2018-day-out; only benign
distributions are used (never attack labels, never external CICDDoS2019 data).

Output: runs/option1_v1/feature_selection.json
"""
from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

import option1_data as D
import option1_lib as L
import train_cicids_lodo_v5_candidate as V5

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "option1_v1"
PARITY = ROOT.parent.parent / "phase-3" / "sentinel-ai-inference" / "parity" / "parity_report_improved_vs_original.json"
SEED = V5.SEED
N_PER_DAY = 20_000


def main() -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    out_path = RUN / "feature_selection.json"
    if out_path.exists():
        print("feature_selection.json exists - refusing to overwrite (selection is frozen)", file=sys.stderr)
        return 2
    rng = np.random.default_rng(SEED)
    cands = L.RAW_CANDIDATES + list(L.DERIVED) + list(L.INDICATORS)
    raw_cols = L.raw_columns_needed(cands)
    t0 = time.time()
    f17 = []
    for name in D.DAYS_2017:
        X, lab, _, _ = D.load_2017_day(name, raw_cols, benign_only=True)
        X = X[rng.choice(len(X), size=min(N_PER_DAY, len(X)), replace=False)]
        f17.append(L.compute_features(D.as_raw(X, raw_cols), cands))
        print(f"2017 {name}: {len(X)} benign rows ({time.time() - t0:.0f}s)", flush=True)
    f17 = np.concatenate(f17)
    Xo = D.load_2017_original_benign(raw_cols)
    fo = L.compute_features(D.as_raw(Xo, raw_cols), cands)
    print(f"2017 original extraction: {len(fo)} benign rows", flush=True)
    f18 = []
    for i, (name, path) in enumerate(D.DAYS_2018):
        X, lab, _, info = D.load_2018_day(path, raw_cols, np.random.default_rng(SEED + 200 + i), N_PER_DAY, 0,
                                          benign_only=True)
        f18.append(L.compute_features(D.as_raw(X, raw_cols), cands))
        print(f"2018 {name}: {len(X)} benign rows ({time.time() - t0:.0f}s)", flush=True)
    f18 = np.concatenate(f18)

    parity = json.loads(PARITY.read_text(encoding="utf-8"))["per_feature"]
    stats = {}
    for j, f in enumerate(cands):
        a, b, c = f17[:, j], fo[:, j], f18[:, j]
        degenerate = bool(np.ptp(a) == 0 and np.ptp(b) == 0 and np.ptp(c) == 0)
        inputs = L.raw_columns_needed([f])
        stats[f] = {
            "kind": "derived ratio" if f in L.DERIVED else ("indicator" if f in L.INDICATORS else "raw"),
            "inputs": inputs,
            "ks_extractor": L.ks_distance(b, a), "ks_year": L.ks_distance(a, c),
            "ks_network_same_extractor": L.ks_distance(b, c), "degenerate": degenerate,
            "parity_strict_agreement": {i: round(parity[i]["before"]["within_tol_fraction"], 4) for i in inputs if i in parity},
            "benign_median": {"2017_corrected": float(np.median(a)), "2017_original": float(np.median(b)),
                              "2018": float(np.median(c))},
        }
    selected, reasons = L.select_robust(stats)
    out = {
        "module": "phase2-option1-step1-robust-features", "status": "RESEARCH ONLY",
        "created_utc": datetime.now(timezone.utc).isoformat(), "seed": SEED,
        "rule": {"excluded_categories": L.EXCLUDED_CATEGORIES, "ks_extractor_max": L.KS_EXTRACTOR_MAX,
                 "ks_year_max": L.KS_YEAR_MAX, "min_features": L.MIN_FEATURES,
                 "samples": {"2017_corrected_benign": int(len(f17)), "2017_original_benign": int(len(fo)),
                             "2018_benign": int(len(f18)), "rows_per_day": N_PER_DAY},
                 "labels_used": "BENIGN rows only; no attack labels; no CICDDoS2019 data"},
        "derived_definitions": {k: {"numerator": v[0], "denominator": v[1]} for k, v in L.DERIVED.items()},
        "indicator_definitions": {k: f"{v} == 0" for k, v in L.INDICATORS.items()},
        "selected": selected, "selected_count": len(selected), "reasons": reasons, "stats": stats,
    }
    V5.dump(out_path, out)
    print(f"Selected {len(selected)}: {selected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
