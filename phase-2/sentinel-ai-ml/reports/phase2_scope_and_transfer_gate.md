# Phase 2 scope and cross-dataset gate — 18 November 2026

The active priority is CICIDS2017 known-family and unseen-day evaluation, per-family detection recall, validation-only thresholds, recorded-capture-day false-positive budgets, and explainability. CSE-CIC-IDS2018 adaptation is not being extended. Historical CSE results remain in the record and must not be relabeled as independent successful validation.

## Direct CICIDS2017 / UNSW transfer is not yet a valid experiment

The actual saved CICIDS schema contains 79 numeric features. The actual UNSW binary feature list contains 42 inputs, including categorical `proto`, `service`, `state`, TTL/loss statistics, TCP handshake measurements and cross-connection counts. The feature lists were read from `runs/cicids_known_groups_v1/cache_metadata.json` and `models/feature_columns_unsw_binary.pkl`.

Similar names are insufficient evidence of identical measurement definitions. Potential common concepts include duration, protocol, directional packet counts, directional byte counts and initial windows. Unit conversion, direction conventions, payload-versus-frame lengths, missing-window sentinels, flow termination and extractor versions must be verified. Dataset-specific service/state/count features cannot be fabricated as zero to claim transfer.

Before a bidirectional transfer experiment:

1. Establish and version a genuinely common measurement contract, preferably by extracting both raw captures with the same validated extractor.
2. Document binary label mapping and domain-specific attack families. Detection recall is not multiclass family attribution accuracy.
3. Train a separate reduced-feature candidate. Retain original models. Set preprocessing and thresholds only from source training/validation; do not calibrate on target test labels.
4. Freeze target selection and provenance. Already examined source releases are retrospective evidence, not a pristine independent field test.

No CICIDS↔UNSW performance number is claimed by this schema check. Cross-dataset evaluation remains pending this gate; running incompatible columns would produce a misleading result.

## Rare families and explanations

The new baseline compares binary-balanced Random Forest with family-weighted XGBoost. All available rare-family training examples below the cap are retained. SMOTE is not automatically applied to network-flow statistics because synthetic combinations require validity checks, and the smallest families have very few independent groups. It may be compared on training only after this baseline; it must never create validation/test rows.

XGBoost provides native TreeSHAP through `pred_contribs=True`; the new run verifies that contributions plus the bias sum to the raw prediction margin. The fixed sample is from validation. This is an explanation of the XGBoost candidate, not automatically of a selected RF, and it is not evidence that influential features cause attacks.

Reference: https://xgboost.readthedocs.io/en/stable/python/python_api.html
