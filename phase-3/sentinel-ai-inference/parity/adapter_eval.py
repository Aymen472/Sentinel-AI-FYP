"""Evaluate cicflowmeter_adapter on the full Friday pairs with a fit/held-out split (no leakage).

Fit part (rules derived here): Bot pairs. Held out: PortScan + DDoS pairs, and benign Java flows starting >= 16:00 UTC
(afternoon). Reports, per variant (raw, each rule, all rules): features matching x/79 on held-out pairs, median |score diff|
vs training rows, verdict agreement, recall per attack, benign FPR (afternoon and whole day); plus the corrected-CSV
benign FPR on the same windows. Frozen v4 is read-only; SHA-256 checked before/after.
Usage: python adapter_eval.py <merged java csv> <out json>
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
java_csv, out_json = sys.argv[1], Path(sys.argv[2])
sys.argv = [sys.argv[0], java_csv, str(HERE / "_unused.json")]
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import java_cicflowmeter_parity_v2 as p2  # noqa: E402
from cicflowmeter_adapter import adapt  # noqa: E402
from exporter_parity import IMPROVED_TO_V4  # noqa: E402

AFTERNOON = pd.Timestamp("2017-07-07 16:00:00")
frozen_before = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
d = pd.read_pickle(HERE / "adapter_pairs_friday.pkl")
R, J, L = d["R"], d["J"], d["label"]
eng = p2.BatchHybrid()
th = eng.threshold
held = L != "Bot"
sr = eng.scores(R)

# benign Java flows (labels from the corrected re-extraction, as in parity v2)
java = p2.load_java()
imp = pd.read_csv(p2.ML / "data" / "cicids2017_improved" / "friday.csv", low_memory=False)
imp.columns = [c.strip() for c in imp.columns]
imp = imp[imp["Label"].astype(str).str.strip().str.upper() == "BENIGN"].copy()
imp["_min"] = pd.to_datetime(imp["Timestamp"], errors="coerce").dt.floor("min")
keys = set(zip(imp["Flow ID"].astype(str), imp["_min"]))
jb = java[[k in keys for k in zip(java["Flow ID"].astype(str), java["_min"])]].reset_index(drop=True)
jb_aft = (jb["_min"] >= AFTERNOON).to_numpy()
impv = imp.rename(columns=IMPROVED_TO_V4)
s_imp = eng.scores(impv)
imp_aft = (imp["_min"] >= AFTERNOON).to_numpy()
csv_fpr = {"whole_day": round(float((s_imp >= th).mean()), 4), "afternoon": round(float((s_imp[imp_aft] >= th).mean()), 4),
           "n_whole_day": int(len(imp)), "n_afternoon": int(imp_aft.sum())}

variants = {"raw": (), "subflow": ("subflow",), "flags01": ("flags01",), "subflow+flags01": ("subflow", "flags01")}
res = {}
for name, rules in variants.items():
    Ja = adapt(J, rules) if rules else J
    pf = p2.per_feature(R[held].reset_index(drop=True), Ja[held].reset_index(drop=True))
    sj = eng.scores(Ja)
    pr, pj = sr >= th, sj >= th
    sb = eng.scores(adapt(jb, rules) if rules else jb)
    res[name] = {
        "features_matching_heldout": int(sum(v["matches"] for v in pf.values())),
        "median_abs_score_diff_heldout": round(float(np.median(np.abs(sr[held] - sj[held]))), 4),
        "median_score_java_heldout": round(float(np.median(sj[held])), 4),
        "verdict_agreement_heldout": round(float((pr[held] == pj[held]).mean()), 4),
        "recall_java": {lab: round(float(pj[L == lab].mean()), 4) for lab in ("PortScan", "DDoS", "Bot")},
        "benign_fpr_java": {"whole_day": round(float((sb >= th).mean()), 4), "afternoon": round(float((sb[jb_aft] >= th).mean()), 4),
                            "n_whole_day": int(len(jb)), "n_afternoon": int(jb_aft.sum())},
    }
    print(name, json.dumps(res[name]))

frozen_after = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
report = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "split": {"fit": "Bot pairs (12:34-15:59 UTC) + CSE-CIC-IDS2018 v3 findings", "held_out": "PortScan + DDoS pairs; benign flows >= 16:00 UTC"},
          "pairs": {"total": int(len(R)), "held_out": int(held.sum())}, "threshold": th,
          "training_rows_recall": {lab: round(float((sr[L == lab] >= th).mean()), 4) for lab in ("PortScan", "DDoS", "Bot")},
          "corrected_csv_benign_fpr": csv_fpr, "variants": res, "frozen_models_unchanged": frozen_before == frozen_after}
out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
print("csv benign fpr", csv_fpr, "frozen unchanged", report["frozen_models_unchanged"])
