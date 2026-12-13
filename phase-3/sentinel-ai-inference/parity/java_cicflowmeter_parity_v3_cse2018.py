"""Parity v3: our official-source Java CICFlowMeter (Docker, commit 98a5eba) vs CIC's OFFICIAL processed CSV, same packets.

Data (public, no login): CSE-CIC-IDS2018, Thursday 15-02-2018.
  * pcap  : member pcap/UCAP172.31.69.25 of the official pcap.zip (the web server attacked by DoS-GoldenEye and
            DoS-Slowloris that day), fetched by HTTP range, CRC-32 verified (fetch_zip_member.py).
  * ref   : Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv (CIC's own CICFlowMeter output, already on disk).
The official CSV has no IPs / Source Port, so flows are matched on (Dst Port, Protocol, start second) and ONLY keys
that are unique on both sides are used (no feature value is used for matching). The clock offset between the CSV
timestamps and the pcap is found by scanning whole-hour offsets and taking the one with the most unique matches.
Outputs parity/java_cicflowmeter_parity_v3_cse2018.json. Frozen v4 is used read-only.
Run: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\java_cicflowmeter_parity_v3_cse2018.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
PROJECT = P3.parents[1]
ML = PROJECT / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(P3)); sys.path.insert(0, str(HERE)); sys.path.insert(0, str(ML))
from flow_feature_map import CICIDS_FEATURES  # noqa: E402
from exporter_parity import IMPROVED_TO_V4, agree  # noqa: E402
from java_cicflowmeter_parity_v2 import BatchHybrid, rates, sha256  # noqa: E402
from evaluate_cse_cic_2018_external import ALIASES  # noqa: E402  (v4 name -> 2018 short header)

JAVA_CSV = HERE / "java_cfm_out_cse2018" / "UCAP172.31.69.25.pcap_Flow.csv"
REF_CSV = ML / "data" / "cse_cic_2018_domain_v1" / "validation" / "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv"
FETCH_INFO = ML / "data" / "cse_cic_2018_pcap" / "UCAP172.31.69.25.pcap.json"
OUT = HERE / "java_cicflowmeter_parity_v3_cse2018.json"
MODEL_DIR = ML / "runs" / "cicids_hybrid_v4" / "models"
FEATS_NO_SPORT = [c for c in CICIDS_FEATURES if c != "Source Port"]  # the 2018 CSV has no Source Port


def load_ref() -> pd.DataFrame:
    r = pd.read_csv(REF_CSV, low_memory=False)
    r.columns = r.columns.str.strip()
    r = r[r["Dst Port"].astype(str) != "Dst Port"]  # repeated header rows exist in some 2018 files
    r = r.rename(columns={v: k for k, v in ALIASES.items()})
    r["_t"] = pd.to_datetime(r["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    r["Label"] = r["Label"].astype(str).str.strip()
    return r.dropna(subset=["_t"]).reset_index(drop=True)


def load_java() -> pd.DataFrame:
    j = pd.read_csv(JAVA_CSV, low_memory=False)
    j.columns = [c.strip() for c in j.columns]
    j = j.rename(columns=IMPROVED_TO_V4)
    j["_t"] = pd.to_datetime(j["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    return j.dropna(subset=["_t"]).reset_index(drop=True)


def keyed_unique(df: pd.DataFrame, shift_h: int = 0) -> pd.DataFrame:
    k = (pd.to_numeric(df["Destination Port"], errors="coerce").fillna(-1).astype(int).astype(str) + "|" +
         pd.to_numeric(df["Protocol"], errors="coerce").fillna(-1).astype(int).astype(str) + "|" +
         (df["_t"] + pd.Timedelta(hours=shift_h)).dt.strftime("%Y-%m-%d %H:%M:%S"))
    d = df.assign(_k=k)
    return d[~d["_k"].duplicated(keep=False)]


def keyed(df: pd.DataFrame, shift_h: int = 0) -> pd.DataFrame:
    k = (pd.to_numeric(df["Destination Port"], errors="coerce").fillna(-1).astype(int).astype(str) + "|" +
         pd.to_numeric(df["Protocol"], errors="coerce").fillna(-1).astype(int).astype(str) + "|" +
         (df["_t"] + pd.Timedelta(hours=shift_h)).dt.strftime("%Y-%m-%d %H:%M:%S"))
    return df.assign(_k=k)


def rank_pairs(java: pd.DataFrame, ref: pd.DataFrame, shift_h: int) -> pd.DataFrame:
    """Pair flows inside each (Dst Port, Protocol, second) key that has the SAME number of flows on both sides.
    One flow each -> 'unique' pair (no feature used). Several -> paired by Flow Duration rank ('rank_by_duration');
    Flow Duration agreement on those pairs is biased by construction and is reported separately."""
    j, r = keyed(java), keyed(ref, shift_h)
    nj, nr = j["_k"].map(j["_k"].value_counts()), r["_k"].map(r["_k"].value_counts())
    j = j[j["_k"].map(r["_k"].value_counts()).fillna(0).to_numpy() == nj.to_numpy()]
    r = r[r["_k"].map(java.pipe(keyed)["_k"].value_counts()).fillna(0).to_numpy() == nr.to_numpy()]
    for d in (j, r):
        d["_rank"] = pd.to_numeric(d["Flow Duration"], errors="coerce").groupby(d["_k"]).rank(method="first")
        d["_n"] = d["_k"].map(d["_k"].value_counts())
    m = j.merge(r, on=["_k", "_rank"], suffixes=("_j", "_r"))
    m["_pair"] = np.where(m["_n_j"] == 1, "unique", "rank_by_duration")
    return m


def main() -> None:
    frozen_before = {p.name: sha256(p) for p in sorted(MODEL_DIR.iterdir()) if p.is_file()}
    ref, java = load_ref(), load_java()
    ju = keyed_unique(java)
    best = None
    for h in range(-12, 13):
        n = len(set(keyed_unique(ref, h)["_k"]) & set(ju["_k"]))
        best = max(best or (n, h), (n, h))
    n_best, shift = best
    m = rank_pairs(java, ref, shift)
    unique_pair = (m["_pair"] == "unique").to_numpy()
    J = m[[c + "_j" if c + "_j" in m else c for c in CICIDS_FEATURES if c != "Source Port"]].copy()
    J.columns = FEATS_NO_SPORT
    R = m[[c + "_r" if c + "_r" in m else c for c in FEATS_NO_SPORT]].copy()
    R.columns = FEATS_NO_SPORT
    J = J.apply(pd.to_numeric, errors="coerce"); R = R.apply(pd.to_numeric, errors="coerce")
    labels = m["Label_r" if "Label_r" in m else "Label"].astype(str).str.strip().to_numpy()
    strict = ((J["Total Fwd Packets"] == R["Total Fwd Packets"]) & (J["Total Backward Packets"] == R["Total Backward Packets"])).to_numpy()

    def per_feature(mask):
        out = {}
        for c in FEATS_NO_SPORT:
            a = R[c][mask].fillna(0).to_numpy(float); b = J[c][mask].fillna(0).to_numpy(float)
            ok = agree(a, b)
            out[c] = {"exact": round(float((a == b).mean()), 4) if len(a) else None,
                      "within_1pct": round(float(ok.mean()), 4) if len(a) else None,
                      "matches": bool(len(a) and ok.mean() >= 0.95)}
        return out

    allm = np.ones(len(m), bool)
    pf_all, pf_strict, pf_unique = per_feature(allm), per_feature(strict), per_feature(unique_pair)
    pf_unique_strict = per_feature(unique_pair & strict)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "exporter": {"tool": "official CICFlowMeter source", "commit": "98a5ebad0df579cc8b43eedd3421b3ae87699901",
                     "image": "sentinel-cicflowmeter:98a5eba", "mode": "offline, --network none"},
        "pcap": json.loads(FETCH_INFO.read_text(encoding="utf-8")) if FETCH_INFO.exists() else None,
        "reference": "CSE-CIC-IDS2018 Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv (CIC official CICFlowMeter output)",
        "matching": {"java_flows": int(len(java)), "reference_rows_whole_day_all_hosts": int(len(ref)),
                     "java_unique_keys": int(len(ju)), "clock_shift_hours_applied_to_reference": shift,
                     "matched_pairs": int(len(m)), "unique_pairs": int(unique_pair.sum()),
                     "rank_by_duration_pairs": int((~unique_pair).sum()),
                     "strict_pairs_equal_packet_counts": int(strict.sum()),
                     "match_rate_of_java_flows": round(len(m) / max(1, len(java)), 4),
                     "matched_labels": {k: int(v) for k, v in pd.Series(labels).value_counts().items()},
                     "matched_labels_unique_pairs": {k: int(v) for k, v in pd.Series(labels[unique_pair]).value_counts().items()},
                     "key": "(Dst Port, Protocol, start second) groups with equal flow counts on both sides; one flow -> "
                            "'unique' pair (no feature used); several -> paired by Flow Duration rank (Flow Duration "
                            "agreement is biased for those pairs). Clock shift chosen by unique-key overlap."},
        "rule": {"rel_tol": 0.01, "abs_tol": 1e-6, "match_fraction": 0.95,
                 "features_compared": 78, "note": "Source Port is not in the 2018 CSV"},
        "features_differing_all_pairs": int(sum(not v["matches"] for v in pf_all.values())),
        "features_differing_strict_pairs": int(sum(not v["matches"] for v in pf_strict.values())),
        "features_differing_unique_pairs": int(sum(not v["matches"] for v in pf_unique.values())),
        "features_differing_unique_strict_pairs": int(sum(not v["matches"] for v in pf_unique_strict.values())),
        "per_feature_all_pairs": pf_all, "per_feature_strict_pairs": pf_strict,
        "per_feature_unique_pairs": pf_unique, "per_feature_unique_strict_pairs": pf_unique_strict,
    }
    print("shift", shift, "matched", len(m), "unique", int(unique_pair.sum()), "strict", int(strict.sum()),
          "labels", report["matching"]["matched_labels"], "differing all/strict/unique/unique-strict",
          report["features_differing_all_pairs"], report["features_differing_strict_pairs"],
          report["features_differing_unique_pairs"], report["features_differing_unique_strict_pairs"], "/ 78")

    eng = BatchHybrid()
    sport = pd.to_numeric(m["Source Port"] if "Source Port" in m else m["Source Port_j"], errors="coerce").fillna(0).to_numpy()
    Jf, Rf = J.copy(), R.copy()
    Jf["Source Port"] = sport; Rf["Source Port"] = sport  # same value both sides (taken from the Java flow)
    sj, sr = eng.scores(Jf), eng.scores(Rf)
    pj, pr = sj >= eng.threshold, sr >= eng.threshold
    y = np.array([str(l).upper() != "BENIGN" for l in labels])
    per_label = {}
    for lab in sorted(set(labels)):
        k = labels == lab
        per_label[lab] = {"n": int(k.sum()), "agreement": round(float((pj[k] == pr[k]).mean()), 4),
                          "alert_rate_official_csv": round(float(pr[k].mean()), 4), "alert_rate_java": round(float(pj[k].mean()), 4)}
    report["frozen_v4_predictions"] = {
        "threshold": eng.threshold,
        "prediction_agreement_all": round(float((pj == pr).mean()), 4),
        "prediction_agreement_strict": round(float((pj[strict] == pr[strict]).mean()), 4) if strict.any() else None,
        "prediction_agreement_unique": round(float((pj[unique_pair] == pr[unique_pair]).mean()), 4) if unique_pair.any() else None,
        "official_csv_features": rates(pr, y), "java_features": rates(pj, y),
        "unique_pairs_official_csv_features": rates(pr[unique_pair], y[unique_pair]),
        "unique_pairs_java_features": rates(pj[unique_pair], y[unique_pair]),
        "per_label": per_label,
        "median_abs_score_diff": round(float(np.median(np.abs(sj - sr))), 4),
        "note": "Source Port (absent from the 2018 CSV) is set to the Java value on both sides, so it cannot cause disagreement. "
                "CSE-CIC-IDS2018 is another network/year than the v4 training data: recall/FPR here are cross-dataset numbers.",
    }
    frozen_after = {p.name: sha256(p) for p in sorted(MODEL_DIR.iterdir()) if p.is_file()}
    report["frozen_models_unchanged"] = frozen_before == frozen_after
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["frozen_v4_predictions"], indent=1)); print("wrote", OUT)


if __name__ == "__main__":
    main()
