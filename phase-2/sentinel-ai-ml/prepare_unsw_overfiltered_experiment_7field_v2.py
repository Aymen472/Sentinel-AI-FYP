"""Prepare a labeled, signature-disjoint UNSW-NB15 part-4 holdout for frozen v3."""
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw_unsw_north" / "UNSW-NB15_4.csv"
TRAIN = ROOT.parent / "AI Sentinal" / "data" / "UNSW_NB15_training-set.csv"
TEST = ROOT.parent / "AI Sentinal" / "data" / "UNSW_NB15_testing-set.csv"
CONFIG = ROOT / "runs" / "unsw_hybrid_v3" / "models" / "hybrid_config.pkl"
OUT = ROOT / "data" / "unsw_north_part4_disjoint_holdout_v2.csv"
AUDIT = ROOT / "data" / "unsw_north_part4_disjoint_holdout_v2_audit.json"
EXPECTED_MD5 = "f55875cab7f037fdad40b5b737e7db5e"
RAW_COLUMNS = "srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss service Sload Dload Spkts Dpkts swin dwin stcpb dtcpb smeansz dmeansz trans_depth res_bdy_len Sjit Djit Stime Ltime Sintpkt Dintpkt tcprtt synack ackdat is_sm_ips_ports ct_state_ttl ct_flw_http_mthd is_ftp_login ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm ct_src_ltm ct_src_dport_ltm ct_dst_sport_ltm ct_dst_src_ltm attack_cat label".split()

if OUT.exists() or AUDIT.exists():
    raise FileExistsError("Preserving existing holdout artifacts; remove neither automatically.")
md5 = hashlib.md5(RAW.read_bytes()).hexdigest()
if md5 != EXPECTED_MD5:
    raise ValueError(f"Raw file checksum mismatch: {md5}")
raw = pd.read_csv(RAW, header=None, names=RAW_COLUMNS, low_memory=False)
if raw.shape[1] != 49 or raw["label"].isna().any() or not set(raw["label"].unique()) <= {0, 1}:
    raise ValueError("Unexpected raw schema or missing/nonbinary ground-truth labels.")
old_train = pd.read_csv(TRAIN, low_memory=False)
old_test = pd.read_csv(TEST, low_memory=False)
old_train.columns = old_train.columns.str.strip()
old_test.columns = old_test.columns.str.strip()
old = pd.concat([old_train, old_test], ignore_index=True)
features = joblib.load(CONFIG)["feature_columns"]
raw_lookup = {c.lower(): c for c in raw.columns}
aliases = {"sinpkt":"sintpkt", "dinpkt":"dintpkt", "smean":"smeansz", "dmean":"dmeansz", "response_body_len":"res_bdy_len"}

mapped = pd.DataFrame(index=raw.index)
for feature in features:
    if feature == "rate":
        duration = pd.to_numeric(raw[raw_lookup["dur"]], errors="coerce")
        packets = pd.to_numeric(raw[raw_lookup["spkts"]], errors="coerce") + pd.to_numeric(raw[raw_lookup["dpkts"]], errors="coerce")
        mapped[feature] = ((packets - 1) / duration.replace(0, np.nan)).replace([np.inf, -np.inf], np.nan)
        continue
    source_name = aliases.get(feature, feature).lower()
    if source_name not in raw_lookup:
        raise ValueError(f"Cannot map model feature {feature!r} from raw UNSW columns")
    series = raw[raw_lookup[source_name]]
    if feature in {"proto", "service", "state"}:
        mapped[feature] = series.astype("string").str.strip().replace("", pd.NA)
    else:
        mapped[feature] = pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan)

# Fingerprints use shared model inputs. Broad 7-field keys remove likely prior-row overlaps;
# the fuller 16-field keys deduplicate the new holdout and find conflicting labels.
overlap_fields = ["proto", "state", "dur", "sbytes", "dbytes", "spkts", "dpkts"]
dedup_fields = overlap_fields + ["sttl", "dttl", "service", "smean", "dmean", "swin", "dwin", "stcpb", "dtcpb"]


def fingerprints(frame, fields, rawside):
    canon = {}
    for field in fields:
        if rawside:
            source = aliases.get(field, field).lower()
            source = raw_lookup[source]
            values = mapped[field] if field in mapped else raw[source]
        else:
            values = frame[field]
        if field in {"proto", "service", "state"}:
            canon[field] = values.astype("string").str.strip().str.lower().fillna("__missing__")
        else:
            canon[field] = pd.to_numeric(values, errors="coerce").round(6).fillna(-9.87654321e30)
    return pd.util.hash_pandas_object(pd.DataFrame(canon), index=False).to_numpy(dtype="uint64")

old_overlap = fingerprints(old, overlap_fields, False)
raw_overlap = fingerprints(raw, overlap_fields, True)
old_signatures = set(old_overlap.tolist())
overlap_mask = pd.Series(raw_overlap).isin(old_signatures).to_numpy()
remaining = ~overlap_mask
raw_dedup = fingerprints(raw, dedup_fields, True)
remaining_signatures = raw_dedup[remaining]
remaining_labels = raw.loc[remaining, "label"].astype(int).to_numpy()
groups = pd.DataFrame({"signature": remaining_signatures, "label": remaining_labels}).groupby("signature")["label"].nunique()
conflicting = set(groups[groups > 1].index.tolist())
conflict_mask = pd.Series(remaining_signatures).isin(conflicting).to_numpy()
keep_positions = np.flatnonzero(remaining)[~conflict_mask]
keep_signatures = raw_dedup[keep_positions]
_, first_indices = np.unique(keep_signatures, return_index=True)
keep_positions = keep_positions[np.sort(first_indices)]

holdout = mapped.iloc[keep_positions].copy()
holdout["label"] = raw.iloc[keep_positions]["label"].astype("int8").to_numpy()
holdout["attack_cat"] = raw.iloc[keep_positions]["attack_cat"].astype("string").str.strip().fillna("Normal").to_numpy()
holdout["source_row_number"] = (keep_positions + 1).astype("int32")
if holdout.empty or set(holdout["label"].unique()) != {0, 1}:
    raise ValueError("Holdout is empty or missing one of the two label classes.")
holdout.to_csv(OUT, index=False)

holdout_signatures = fingerprints(raw, dedup_fields, True)[keep_positions]
old_dedup_signatures = set(fingerprints(old, dedup_fields, False).tolist())
if set(holdout_signatures.tolist()) & old_dedup_signatures:
    raise AssertionError("A 16-field holdout fingerprint overlaps a prior train/test row.")

summary = {
    "source": "UNSW-NB15_4.csv, mirrored at Zenodo record 10140548 (DOI 10.5281/zenodo.10140548); original dataset described by UNSW Canberra",
    "source_record_url": "https://zenodo.org/records/10140548",
    "raw_file": str(RAW), "md5": md5, "raw_rows": int(len(raw)),
    "prior_train_test_rows": int(len(old)),
    "prior_rows_removed_by_7_field_fingerprint": int(overlap_mask.sum()),
    "ambiguous_label_signatures_removed": int(len(conflicting)),
    "unique_holdout_rows": int(len(holdout)),
    "holdout_label_counts": {str(k): int(v) for k, v in holdout["label"].value_counts().sort_index().items()},
    "overlap_fingerprint_fields": overlap_fields,
    "within_holdout_dedup_fields": dedup_fields,
    "feature_mapping": {"rate":"(spkts + dpkts - 1) / dur; zero duration becomes missing and is imputed by the fitted training preprocessor", **aliases},
    "checks": {"all_raw_rows_have_binary_labels": True, "raw_schema_has_49_fields": True, "no_16_field_signature_overlap_with_prior_train_or_test": True},
    "limitation": "This is a disjoint row-level holdout from the same UNSW-NB15 release, not an external network capture. Reused official rows are removed by broad feature fingerprints; results assess new rows from this benchmark release."
}
AUDIT.write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps({k: summary[k] for k in ["raw_rows", "prior_train_test_rows", "prior_rows_removed_by_7_field_fingerprint", "ambiguous_label_signatures_removed", "unique_holdout_rows", "holdout_label_counts", "checks"]}, indent=2))
print("Saved holdout:", OUT)
print("Saved audit:", AUDIT)

