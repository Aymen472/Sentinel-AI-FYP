"""Build the three CSV files behind the 'Module 2 IDS improvements' dashboard from the result JSONs (read-only).

Output: runs/generalisation_v7/dashboard/{families,summary,steps}.csv
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "runs" / "generalisation_v7" / "dashboard"
RUNS = [  # (dataset, run label, file, key inside file or None)
    ("CICIDS2017", "v6 (Flow ID split)", ROOT / "runs/generalisation_v6/cicids_results.json", None),
    ("CICIDS2017", "v7 step 1 (leakage fix)", ROOT / "runs/generalisation_v7/cicids_a_results.json", None),
    ("CICIDS2017", "v7 step 2 (+context features)", ROOT / "runs/generalisation_v7/cicids_b_results.json", None),
    ("UNSW-NB15", "v6 (all features)", ROOT / "runs/generalisation_v6/unsw_results.json", "primary_all_features"),
    ("UNSW-NB15", "v6 (no TTL ablation)", ROOT / "runs/generalisation_v6/unsw_results.json", "ablation_no_ttl"),
]
# Previously documented frozen-model figures (different test sets; README / v3 result JSON)
BASELINES = [
    {"dataset": "CICIDS2017", "run": "frozen v4 (production)", "data": "seen (dev split)", "accuracy": 0.9926,
     "precision": None, "recall": None, "fpr": 0.044, "note": "documented dev split, different test set"},
    {"dataset": "CICIDS2017", "run": "frozen v4 (production)", "data": "unseen day (Friday)", "accuracy": None,
     "precision": None, "recall": 0.0214, "fpr": None, "note": "documented: 0% / 2.14% recall on unseen Friday"},
    {"dataset": "UNSW-NB15", "run": "frozen v3 (production)", "data": "seen (official test)", "accuracy": 0.92667,
     "precision": 0.98164, "recall": 0.88335, "fpr": 0.02024, "note": "official UNSW test CSV, different test set"},
]


def pooled(folds, op, path, unseen):
    tp = n = fp = N = 0
    if unseen:
        for f in folds.values():
            h = f["held_out"]
            if not h:
                continue
            o = f["operating_points"][op][path]
            tp += o["families"][h]["tp"]; n += o["families"][h]["n"]; fp += o["fp"]; N += f["test_benign_rows"]
    else:
        ref = folds["all_families_reference"]
        o = ref["operating_points"][op][path]
        tp = sum(v["tp"] for v in o["families"].values()); n = sum(v["n"] for v in o["families"].values())
        fp = o["fp"]; N = ref["test_benign_rows"]
    return {"accuracy": (tp + N - fp) / (n + N), "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / n, "fpr": fp / N}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    fam_rows, sum_rows, done = [], [], {}
    for ds, run, path, key in RUNS:
        if not path.exists():
            done[run] = False
            continue
        done[run] = True
        d = json.loads(path.read_text(encoding="utf-8"))
        folds = (d[key] if key else d)["folds"]
        ref = folds["all_families_reference"]["operating_points"]
        for f in folds.values():
            h = f["held_out"]
            if not h:
                continue
            o1, o5 = f["operating_points"]["op1"], f["operating_points"]["op5"]
            fam_rows.append({"dataset": ds, "run": run, "family": h, "test_rows": f["families"][h]["rows"],
                             "seen_recall_1pct": ref["op1"]["supervised_only"]["families"].get(h, {}).get("recall"),
                             "unseen_recall_1pct": o1["supervised_only"]["families"][h]["recall"],
                             "unseen_fpr_1pct": o1["supervised_only"]["fpr"],
                             "unseen_recall_5pct": o5["fused"]["families"][h]["recall"],
                             "unseen_fpr_5pct": o5["fused"]["fpr"]})
        for data, unseen in (("seen", False), ("unseen", True)):
            for label, op, pth in (("1% FPR, supervised", "op1", "supervised_only"), ("5% FPR, + anomaly", "op5", "fused")):
                sum_rows.append({"dataset": ds, "run": run, "data": data, "setting": label,
                                 **pooled(folds, op, pth, unseen), "note": "same v6/v7 protocol"})
    for ver, path in (("v6", ROOT / "runs/generalisation_v6/cross_results.json"),
                      ("v7 step 4", ROOT / "runs/generalisation_v7/cross_results.json")):
        if not path.exists():
            continue
        cr = json.loads(path.read_text(encoding="utf-8"))
        for direction in ("cicids->unsw", "unsw->cicids"):
            for mode, m in cr[direction].items():
                if not isinstance(m, dict) or "ops" not in m:
                    continue
                for label, op, pth in (("1% FPR, supervised", "op1", "supervised_only"), ("5% FPR, + anomaly", "op5", "fused")):
                    o = m["ops"][op][pth]
                    sum_rows.append({"dataset": "Cross-dataset", "run": f"{ver} {direction.replace('->', ' to ').upper()}",
                                     "data": mode.replace("_", " "), "setting": label, "accuracy": None, "precision": None,
                                     "recall": o["pooled_attack_recall"], "fpr": o["fpr"],
                                     "note": "trained on one dataset, tested on the other"})
    for b in BASELINES:
        sum_rows.append({**b, "setting": "documented"})
    steps = [
        {"step": "1", "name": "Leakage fix (split by exact feature vector, de-duplicated)", "status": "done" if done.get("v7 step 1 (leakage fix)") else "running"},
        {"step": "2", "name": "Connection-context features for PortScan", "status": "done" if done.get("v7 step 2 (+context features)") else ("running" if done.get("v7 step 1 (leakage fix)") else "waiting")},
        {"step": "3", "name": "Fusion with 0.2% anomaly share", "status": "done" if done.get("v7 step 1 (leakage fix)") else "waiting"},
        {"step": "4", "name": "Site calibration UNSW to CICIDS", "status": "done" if (ROOT / "runs/generalisation_v7/cross_results.json").exists() else ("running" if done.get("v7 step 2 (+context features)") else "waiting")},
        {"step": "5", "name": "Pick best variant + report", "status": "done" if (ROOT / "runs/generalisation_v7/REPORT.md").exists() else "waiting"},
    ]
    for name, rows in (("families", fam_rows), ("summary", sum_rows), ("steps", steps)):
        cols = list(dict.fromkeys(k for r in rows for k in r))
        with (OUT / f"{name}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({k: ("" if r.get(k) is None else (round(r[k], 6) if isinstance(r.get(k), float) else r[k])) for k in cols})
    print({k: len(v) for k, v in (("families", fam_rows), ("summary", sum_rows), ("steps", steps))})


if __name__ == "__main__":
    main()
