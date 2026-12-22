"""v11-live vs frozen v4 on the REAL Friday-WorkingHours.pcap, flows made by the official Java CICFlowMeter (98a5eba).

This is the packet -> flow -> model path the lab test uses (score_pcap_java.py), on the full CICIDS2017 Friday capture
(MD5-verified, 594,624 Java flows). All models are read-only; frozen v4 hashes are checked before and after.

Labels: each Java flow gets the label of the corrected CICIDS2017 re-extraction (data/cicids2017_improved/friday.csv)
with the same Flow ID and start minute. Keys with both BENIGN and attack rows, and Java flows with no labelled twin,
are left out and counted.
Context features (v11 only) are computed on the WHOLE Java flow stream, ordered by flow start, with the same functions
that built the training data (generalisation_v7.context_features, generalisation_v9.dst_context).

Models scored on the same labelled flows:
  v4 raw            frozen v4, Java features as exported
  v4 + subflow      frozen v4 with the opt-in exporter adapter used by score_pcap_java.py
  v11 all-days      runs/cicids_v11_live/bundle_all (Friday was IN its training data -> optimistic, seen day)
  v11 Mon-Thu       runs/cicids_v11_live/bundle_monthu (Friday never seen; only DDoS and Botnet are unseen families,
                    PortScan is seen: Thursday "Infiltration - Portscan" is mapped to PortScan)
Limit: the exporter differences were diagnosed on this same Friday capture (v11_friday_diag.py) before the adapter and
the v11j column list were chosen, so the v2 Friday result is not fully independent.
v2 (2026-12-19): v11 inputs get the exporter adapter (Subflow Fwd/Bwd Bytes, Down/Up Ratio recomputed), and every
bundle run in V11_EVAL_RUNS is scored (cicids_v11_live = all 72 features; cicids_v11j_live = exporter-robust retrain).
Output: parity/v11_friday_java_eval_v2.json
Run: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\v11_friday_java_eval.py
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
JAVA_CSV = HERE / "java_cfm_out_friday_full" / "Friday-WorkingHours.merged_Flow.csv"
import os  # noqa: E402
# v2: the v11 exporter adapter (v11_shadow.adapt_exporter) is applied before v11 scoring; several bundle runs
RUNS = [r.strip() for r in os.environ.get("V11_EVAL_RUNS", "cicids_v11_live,cicids_v11j_live").split(",") if r.strip()]
OUT = HERE / os.environ.get("V11_EVAL_OUT", "v11_friday_java_eval_v2.json")
for p in (str(P3), str(HERE), str(ML)):
    if p not in sys.path:
        sys.path.insert(0, p)
_argv = sys.argv
sys.argv = [sys.argv[0], str(JAVA_CSV), str(HERE / "_unused.json")]  # parity module reads argv at import
import java_cicflowmeter_parity_v2 as p2  # noqa: E402
sys.argv = _argv
from cicflowmeter_adapter import adapt  # noqa: E402
from exporter_parity import IMPROVED_TO_V4  # noqa: E402
from v11_shadow import V11Shadow  # noqa: E402
import generalisation_v6 as G  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402

FPR_NOTE = "FPR = alerts on BENIGN-labelled Java flows / BENIGN-labelled Java flows"


def label_java(java: pd.DataFrame):
    imp = pd.read_csv(ML / "data" / "cicids2017_improved" / "friday.csv", usecols=["Flow ID", "Timestamp", "Label"],
                      low_memory=False)
    imp["Label"] = imp["Label"].astype(str).str.strip()
    imp = imp[~imp["Label"].str.contains("Attempted", case=False)]
    imp["_min"] = pd.to_datetime(imp["Timestamp"], errors="coerce").dt.floor("min")
    imp["fam"] = np.where(imp["Label"].str.upper() == "BENIGN", "Normal",
                          imp["Label"].map(G.CICIDS_FAMILY).fillna("UNMAPPED"))
    per_key = imp.groupby([imp["Flow ID"].astype(str), "_min"])["fam"].agg(lambda s: "|".join(sorted(set(s))))
    keys = pd.MultiIndex.from_arrays([java["Flow ID"].astype(str), java["_min"]])
    fam = per_key.reindex(keys).to_numpy()
    fam = np.where(pd.isna(fam), "UNLABELLED", fam).astype(object)
    return fam


def rates(score, thr, fam):
    alert = score >= thr
    ben = fam == "Normal"
    out = {"threshold": float(thr), "benign_flows": int(ben.sum()), "benign_alerts": int(alert[ben].sum()),
           "fpr": float(alert[ben].mean()) if ben.any() else None,
           "fpr_wilson95": G.wilson(int(alert[ben].sum()), int(ben.sum())), "families": {}}
    tp = n = 0
    for f in sorted(set(fam) - {"Normal"}):
        m = fam == f
        k = int(alert[m].sum())
        out["families"][f] = {"recall": k / int(m.sum()), "tp": k, "n": int(m.sum()), "wilson95": G.wilson(k, int(m.sum()))}
        tp, n = tp + k, n + int(m.sum())
    out["pooled_recall"] = tp / max(n, 1)
    return out


def main():
    v4_dir = p2.MODEL_DIR
    before = {p.name: p2.sha256(p) for p in sorted(v4_dir.iterdir()) if p.is_file()}
    java = p2.load_java()  # renamed to v4 names, '_min' = start minute
    raw_n = len(java)
    # v11 context on the whole stream, ordered by flow start (same functions as the training data)
    ts = pd.to_datetime(java["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    ts_iso = ts.dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    src, dst = java["Src IP"].astype(str).to_numpy(), java["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(java["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(java["Destination Port"], errors="coerce").fillna(0).to_numpy()
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts_iso), V9.dst_context(src, dst, dp, ts_iso)])

    fam = label_java(java)
    counts = pd.Series(fam).value_counts().to_dict()
    keep = np.isin(fam, ["Normal", "PortScan", "DDoS", "Botnet"])
    flow_cols = G.cicids_features()
    num = lambda c: pd.to_numeric(java[c], errors="coerce").fillna(0.0).astype("float64")  # noqa: E731
    fwd, bwd = num("Total Fwd Packets"), num("Total Backward Packets")
    tot = (fwd + bwd).replace(0, np.nan)
    java_v11 = java.copy()  # same formulas as v11_shadow.adapt_exporter (v4 keeps its own inputs)
    java_v11["Subflow Fwd Bytes"] = (num("Total Length of Fwd Packets") / tot).fillna(0.0)
    java_v11["Subflow Bwd Bytes"] = (num("Total Length of Bwd Packets") / tot).fillna(0.0)
    java_v11["Down/Up Ratio"] = (bwd / fwd.replace(0, np.nan)).fillna(0.0)
    Xf = java_v11[flow_cols].apply(pd.to_numeric, errors="coerce").to_numpy("float64")
    Xraw = java[flow_cols].apply(pd.to_numeric, errors="coerce").to_numpy("float64")  # exporter-native (v11n) bundles
    finite = np.isfinite(Xf).all(axis=1) & np.isfinite(Xraw).all(axis=1)
    keep &= finite
    java_k, fam_k = java[keep].reset_index(drop=True), fam[keep]
    M = np.hstack([Xf[keep], ctx[keep]])
    M_native = np.hstack([Xraw[keep], ctx[keep]])

    report = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "pcap": "Friday-WorkingHours.pcap (official CIC download, MD5 verified), full day",
              "exporter": "official Java CICFlowMeter commit 98a5eba, offline Docker",
              "java_flows": int(raw_n), "label_counts_all_java_flows": {str(k): int(v) for k, v in counts.items()},
              "scored_flows": int(keep.sum()), "non_finite_dropped": int((~finite).sum()),
              "labelling": "Flow ID + start minute against data/cicids2017_improved/friday.csv; mixed or missing keys "
                           "left out", "fpr_definition": FPR_NOTE, "models": {}}

    eng = p2.BatchHybrid()
    for name, frame in (("v4_raw", java_k), ("v4_subflow_adapter", adapt(java_k, ("subflow",)))):
        s = eng.scores(frame)
        report["models"][name] = {"op_frozen": rates(s, eng.threshold, fam_k)}
        print(name, json.dumps({k: v for k, v in report["models"][name]["op_frozen"].items() if k != "families"}))
    for run in RUNS:
        for bundle in ("bundle_all", "bundle_monthu"):
            key = f"{run}/{bundle}"
            d = ML / "runs" / run / bundle
            if not (d / "v11_config.json").exists():
                report["models"][key] = {"missing": str(d)}
                continue
            sh = V11Shadow(d)
            s = sh.score_matrix(M_native if sh.native else M)["score"]
            report["models"][key] = {op: rates(s, t, fam_k) for op, t in sh.cfg["thresholds"].items()}
            report["models"][key]["exporter_adapter"] = not sh.native
            report["models"][key]["friday_in_training"] = bundle == "bundle_all"
            report["models"][key]["zeroed_features"] = sh.cfg.get("zeroed_features", [])
            for op in sh.cfg["thresholds"]:
                r = report["models"][key][op]
                print(key, op, "FPR", round(r["fpr"], 4), "recall", round(r["pooled_recall"], 4),
                      {f: round(v["recall"], 4) for f, v in r["families"].items()})
    after = {p.name: p2.sha256(p) for p in sorted(v4_dir.iterdir()) if p.is_file()}
    report["frozen_v4_unchanged"] = before == after
    OUT.write_text(json.dumps(report, indent=2, default=float), encoding="utf-8")
    print("wrote", OUT, "frozen v4 unchanged:", before == after)


if __name__ == "__main__":
    main()
