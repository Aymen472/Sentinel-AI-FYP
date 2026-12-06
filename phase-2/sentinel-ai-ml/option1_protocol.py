"""Freeze the Option 1 pre-registration (runs/option1_v1/protocol.json) BEFORE any training/evaluation result exists.

Refuses to run if protocol.json or any results_*.json already exists. Records the selected features, the model,
the threshold rule, the metrics, the external captures and the SHA-256 of the code that will produce the results.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

import option1_data as D
import option1_train_eval as T
import train_cicids_lodo_v5_candidate as V5


def main() -> int:
    p = T.RUN / "protocol.json"
    if p.exists() or list(T.RUN.glob("results_*.json")):
        print("protocol already frozen or results exist - refusing", file=sys.stderr)
        return 2
    sel = json.loads((T.RUN / "feature_selection.json").read_text(encoding="utf-8"))
    protocol = {
        "module": "phase2-option1-v1", "status": "RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched",
        "frozen_utc": datetime.now(timezone.utc).isoformat(), "seed": T.SEED,
        "pre_registration": ("Written after step 1 (benign-only feature selection) and BEFORE any model in this study "
                             "was trained or any held-out/external row was scored. External captures are evaluated "
                             "exactly once with this design and are never used for tuning."),
        "features": {"primary": sel["selected"], "count": sel["selected_count"],
                     "feature_selection_sha256": T.file_sha(T.RUN / "feature_selection.json"),
                     "ablation_all72": "v5's 72 features through the identical pipeline (isolates the feature effect)",
                     "sensitivity_relaxed": {
                         "features": T.feature_list("relaxed"), "ks_limit_both": T.RELAXED_KS,
                         "why": ("Declared AFTER seeing the benign-only KS statistics of step 1 (the strict primary "
                                 "rule left 10 features, 4 of them near-constant flags) but BEFORE any model was "
                                 "trained or any detection result existed. Reported as a sensitivity analysis, "
                                 "not as the primary.")}},
        "data": {"2017": "corrected CICIDS2017 (Engelen et al.), all five days, Attempted-* rows excluded",
                 "2018": {k: str(v.relative_to(T.ROOT)) for k, v in D.DAYS_2018},
                 "2018_sampling": "per day <= 150,000 benign + <= 60,000 per attack label, seeds as cse2018_crossyear_v1 (identical rows)",
                 "validation_split": "20% grouped hash split per day (2017 Flow ID; 2018 Timestamp|Dst Port)"},
        "normalisation": {
            "transform": "signed log1p, then (x - median) / IQR",
            "training_days": "statistics of that day's own BENIGN training-split rows",
            "unseen_primary": f"pooled reference of benign training rows (<= {T.REF_BENIGN_PER_DAY} per training day)",
            "transductive_secondary": "statistics of all rows of the test capture (label-free; v5 convention)",
            "adapted": f"statistics of a random {[f'{x:.0%}' for x in T.ADAPT_FRACS]} of the test capture's BENIGN rows"},
        "model": {"supervised": "HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63, "
                                "l2_regularization=1.0, early_stopping=False) with group-balanced sample weights",
                  "weights": "each class 1/2; within class equal per dataset, per day, per attack label (option1_lib.balanced_weights)",
                  "training_sample": f"per day <= {T.MAX_BENIGN_TRAIN_PER_DAY} benign, <= {T.MAX_ATTACK_TRAIN_PER_LABEL} per attack label",
                  "anomaly": f"IsolationForest(200, max_samples=512) on <= {T.IF_BENIGN_PER_DAY} benign training rows per day"},
        "threshold_rule": {"anomaly": f"t_a at {T.FPR_ANOMALY:.0%} day-weighted benign FPR on training-day validation",
                           "supervised": f"t_s = lowest threshold with fused (sup OR anomaly) day-weighted validation FPR <= {T.FPR_TOTAL:.0%}",
                           "adapted": "same rule re-applied on the calibration benign rows only (unweighted)"},
        "experiments": {"lodo_2017": "train other 2017 days + all six 2018 days; test held-out 2017 day",
                        "lodo_2018": "train all 2017 days + other five 2018 days; test held-out 2018 day",
                        "external": {k: str(v.relative_to(T.ROOT)) for k, v in D.EXTERNAL.items()},
                        "external_training": "all 11 days",
                        "external_sampling": f"all benign rows + uniform random <= {D.EXTERNAL_MAX_ATTACK} attack rows per file",
                        "adaptation_repeats": {"internal": T.ADAPT_SEEDS_INTERNAL, "external": T.ADAPT_SEEDS_EXTERNAL},
                        "baselines_external": "stored v5 all-days model (v5 convention) and frozen v4 hybrid, read-only",
                        "baselines_internal": "v5/v4 LODO numbers from runs/cicids_lodo_v5_candidate; 2017+2018 (72 features, per-day normalisation, unbalanced) from runs/cse2018_crossyear_v1 B1/B2/B3"},
        "metrics": ["recall", "FPR with 95% Wilson interval", "precision", "F1", "precision at 1% prevalence",
                    "supervised PR-AUC / ROC-AUC", "per-label recall", "unseen-family recall", "anomaly-only TPs"],
        "primary_reporting": "'unseen' (pooled reference) is the headline; 'adapted' is reported separately and never mixed",
        "code_sha256": T.code_hashes(),
    }
    V5.dump(p, protocol)
    print(json.dumps(protocol["features"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
