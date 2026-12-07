"""Read-only duplicate audit (no training, no writes to data/). Writes runs/generalisation_v6/duplicate_audit.json.

Duplicate = identical values in every column except identifiers (Flow ID, IPs, Timestamp, row id, label columns).
Ports and all flow statistics count. Also measures: label-conflicting duplicates, and for the v6 study whether any
test row has an exact model-input twin in the training buckets (leakage).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
ID_COLS = {"flow id", "src ip", "dst ip", "source ip", "destination ip", "timestamp", "id", "unnamed: 0",
           "simillarhttp", "label", "attack_cat", "stime", "ltime", "srcip", "dstip", "attempted category"}


def audit_frame_hashes(hashes: np.ndarray, labels: np.ndarray):
    s = pd.DataFrame({"h": hashes, "y": labels})
    n = len(s)
    dup = s.duplicated("h").sum()
    per = s.groupby("h")["y"].nunique()
    conflict_keys = per[per > 1].index
    conflict_rows = int(s["h"].isin(conflict_keys).sum())
    benign_mask = s["y"].astype(str).str.upper().isin(["BENIGN", "NORMAL", "0"])
    out = {"rows": int(n), "exact_duplicate_rows": int(dup), "duplicate_pct": float(dup / n),
           "unique_rows": int(n - dup), "rows_in_label_conflicting_groups": conflict_rows,
           "duplicate_pct_benign": float(s[benign_mask].duplicated("h").mean()) if benign_mask.any() else None,
           "duplicate_pct_attack": float(s[~benign_mask].duplicated("h").mean()) if (~benign_mask).any() else None}
    return out


def csv_hashes(path, header="infer", names=None, label_col="Label", chunksize=500_000):
    hs, ys = [], []
    for ch in pd.read_csv(path, header=0 if header == "infer" else None, names=names, low_memory=False,
                          chunksize=chunksize):
        ch.columns = [str(c).strip() for c in ch.columns]
        ch = ch.loc[:, ~pd.Index(ch.columns).duplicated()]
        lab = ch[label_col].astype(str).str.strip()
        feat = ch[[c for c in ch.columns if c.lower() not in ID_COLS]]
        hs.append(pd.util.hash_pandas_object(feat.astype(str), index=False).to_numpy())
        ys.append(lab.to_numpy())
    return np.concatenate(hs), np.concatenate(ys)


def main():
    res = {"definition": "identical in every column except identifiers " + str(sorted(ID_COLS))}
    files = {
        "CICIDS2017_corrected/" + d: (DATA / "cicids2017_improved" / f"{d}.csv", "Label")
        for d in ["monday", "tuesday", "wednesday", "thursday", "friday"]}
    files["CICIDS2017_original_dev_sample (v4 training file)"] = (DATA / "cicids_dev.csv", "Label")
    for p in sorted((DATA / "cse_cic_2018_subset_v1").glob("*.csv")) + sorted((DATA / "external_cse_cic_ids2018").glob("*.csv")):
        files["CSE-CIC-IDS2018/" + p.name.split("_")[0]] = (p, "Label")
    files["CICDDoS2019/Portmap"] = (DATA / "external_ddos2019_portmap_v1" / "Portmap.csv", "Label")
    for p in sorted((DATA / "external_ddos2019_option1").glob("*.csv")):
        files["CICDDoS2019/" + p.stem] = (p, "Label")
    all_cic17 = ([], [])
    for name, (path, lab) in files.items():
        h, y = csv_hashes(path, label_col=lab)
        res[name] = audit_frame_hashes(h, y)
        if name.startswith("CICIDS2017_corrected"):
            all_cic17[0].append(h)
            all_cic17[1].append(y)
        print(name, res[name], flush=True)
    res["CICIDS2017_corrected/ALL_DAYS"] = audit_frame_hashes(np.concatenate(all_cic17[0]), np.concatenate(all_cic17[1]))

    # UNSW-NB15 part 4 (raw, no header)
    import generalisation_v6 as G
    raw = pd.read_csv(DATA / "raw_unsw_north" / "UNSW-NB15_4.csv", header=None, names=G.UNSW_RAW_COLUMNS,
                      low_memory=False)
    feat = raw[[c for c in raw.columns if c.lower() not in ID_COLS]]
    h = pd.util.hash_pandas_object(feat.astype(str), index=False).to_numpy()
    res["UNSW-NB15/part4_raw"] = audit_frame_hashes(h, raw["label"].astype(str).to_numpy())
    print("UNSW", res["UNSW-NB15/part4_raw"], flush=True)

    # v6 leakage, CICIDS: test-bucket rows (and held-out families) whose v6 model-input vector occurs in train buckets
    cols = G.cicids_features()
    X, lab, fam, keys, days, _ = G.load_cicids(cols)
    b = G.bucket(keys, "cicids-v6")
    hx = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    tr = np.isin(b, G.SPLIT["train_buckets"])
    te = np.isin(b, G.SPLIT["test_buckets"])
    train_set = set(hx[tr].tolist())
    in_train = np.fromiter((v in train_set for v in hx), bool, len(hx))
    leak = {"note": "v6 CICIDS split groups by day|Flow ID, not by feature vector; this counts test rows whose exact "
                    "72-feature vector also occurs among train-bucket rows (any label)"}
    ben = fam == "Normal"
    leak["benign_test_rows"] = int((te & ben).sum())
    leak["benign_test_rows_with_train_twin"] = int((te & ben & in_train).sum())
    for f in sorted(set(fam[~ben])):
        m = fam == f
        # in the held-out fold none of this family is in train; twins would come from benign/other families
        tr_other = set(hx[tr & (fam != f)].tolist())
        leak[f"heldout_{f}_rows_with_twin_in_train_of_its_fold"] = int(sum(v in tr_other for v in hx[m]))
        leak[f"heldout_{f}_rows"] = int(m.sum())
        leak[f"seen_{f}_test_rows_with_train_twin"] = int((m & te & in_train).sum())
        leak[f"seen_{f}_test_rows"] = int((m & te).sum())
    res["v6_cicids_leakage"] = leak
    print(leak, flush=True)
    # v6 UNSW: split key IS the model-input vector, so twins cannot straddle splits by construction
    res["v6_unsw_leakage"] = "0 by construction: split key = hash of the exact model-input vector"
    out = ROOT / "runs" / "generalisation_v6" / "duplicate_audit.json"
    out.write_text(json.dumps(res, indent=2, default=float), encoding="utf-8")
    print("written", out)


if __name__ == "__main__":
    sys.exit(main())
