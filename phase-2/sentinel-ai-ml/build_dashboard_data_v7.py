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
    ("CICIDS2017", "v9 c (+destination features)", ROOT / "runs/generalisation_v9/cicids_c_results.json", None),
    ("CICIDS2017", "v9 d (destination features, no source counts)", ROOT / "runs/generalisation_v9/cicids_d_results.json", None),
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


def joint_complete():
    """Joint plan = reference + each attack label + DoS-both, then per dataset a reference + its own labels."""
    p = ROOT / "runs/generalisation_v8/joint_results.json"
    if not p.exists():
        return False
    d = json.loads(p.read_text(encoding="utf-8"))
    n_att = sum(1 for k in d["label_counts"] if not k.endswith(":Normal"))
    return len(d["folds"]) >= 2 * n_att + 4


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
    for tag, ms in (("v7 step 2", ROOT / "runs/generalisation_v8/multisource_results.json"),
                    ("v9 c", ROOT / "runs/generalisation_v9/cicids_c_results.json"),
                    ("v9 d", ROOT / "runs/generalisation_v9/cicids_d_results.json")):
        if not ms.exists():
            continue
        folds = json.loads(ms.read_text(encoding="utf-8"))["folds"]
        for f in folds.values():
            h = f["held_out"]
            if not h:
                continue
            o1, o5 = f["operating_points"]["op1"]["supervised_only"], f["operating_points"]["op5"]["fused"]
            variants = [("1 source (original)", o1["families"][h]["recall"], o1["fpr"], o5["families"][h]["recall"], o5["fpr"])]
            for k, v in ((k, v) for k, v in f["alt"].items() if k in ("sources_10", "sources_unique")):
                variants.append((f"{k.split('_')[1]} sources" if k != "sources_unique" else "new source per flow",
                                 v["op1"]["supervised_only"]["families"][h]["recall"], v["op1"]["supervised_only"]["fpr"],
                                 v["op5"]["fused"]["families"][h]["recall"], v["op5"]["fused"]["fpr"]))
            for run, r1, f1, r5, f5 in variants:
                fam_rows.append({"dataset": "CICIDS2017 multi-source test", "run": f"{tag}: {run}", "family": h,
                                 "test_rows": f["families"][h]["rows"], "seen_recall_1pct": None,
                                 "unseen_recall_1pct": r1, "unseen_fpr_1pct": f1, "unseen_recall_5pct": r5,
                                 "unseen_fpr_5pct": f5})
    jr = ROOT / "runs/generalisation_v8/joint_results.json"
    js = ROOT / "runs/generalisation_v8/joint_sitethr_results.json"
    if joint_complete():
        J = json.loads(jr.read_text(encoding="utf-8"))
        S = json.loads(js.read_text(encoding="utf-8")) if js.exists() else {"folds": {}}
        labels = [l for l in J["label_counts"] if not l.endswith(":Normal")]
        for l in labels:
            d = l.split(":")[0]
            fam = ("CICIDS " if d == "CIC" else "UNSW ") + l.split(":")[1]
            srcs = [("joint model, one shared threshold", J["folds"].get(f"heldout_{l}"), "ops"),
                    ("joint model, per-dataset threshold", S["folds"].get(f"heldout_{l}"), "ops_site"),
                    ("single-dataset model, same 17 features", J["folds"].get(f"{d}_only_heldout_{l}"), "ops")]
            ref = J["folds"]["all_families_reference"]["ops"]["op1"]["supervised_only"]["families"][l]["recall"]
            for run, f, key in srcs:
                if not f or key not in f:
                    continue
                o1, o5 = f[key]["op1"]["supervised_only"], f[key]["op5"]["fused"]
                fam_rows.append({"dataset": "Joint CICIDS2017 + UNSW-NB15", "run": run, "family": fam,
                                 "test_rows": o1["families"][l]["n"], "seen_recall_1pct": ref if run.startswith("joint model, one") else None,
                                 "unseen_recall_1pct": o1["families"][l]["recall"], "unseen_fpr_1pct": o1["fpr_by_dataset"][d],
                                 "unseen_recall_5pct": o5["families"][l]["recall"], "unseen_fpr_5pct": o5["fpr_by_dataset"][d]})
        for d, dname in (("CIC", "CICIDS2017"), ("UNSW", "UNSW-NB15")):
            for run, src, key, pre in (("joint model, one shared threshold", J, "ops", "heldout_"),
                                       ("joint model, per-dataset threshold", S, "ops_site", "heldout_"),
                                       ("single-dataset model, same 17 features", J, "ops", f"{d}_only_heldout_")):
                fl = [src["folds"].get(pre + l) for l in labels if l.startswith(d + ":")]
                if not all(fl) or any(key not in f for f in fl):
                    continue
                for label, op, pth in (("1% FPR, supervised", "op1", "supervised_only"), ("5% FPR, + anomaly", "op5", "fused")):
                    tp = n = 0; fprs = []
                    for l, f in zip([l for l in labels if l.startswith(d + ":")], fl):
                        o = f[key][op][pth]; tp += o["families"][l]["tp"]; n += o["families"][l]["n"]; fprs.append(o["fpr_by_dataset"][d])
                    sum_rows.append({"dataset": "Joint CICIDS2017 + UNSW-NB15", "run": run, "data": f"unseen, {dname} families",
                                     "setting": label, "accuracy": None, "precision": None, "recall": tp / n,
                                     "fpr": sum(fprs) / len(fprs), "note": f"FPR on {dname} normal test rows, mean over folds"})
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
    fz = ROOT / "runs/generalisation_v10/fusion_results.json"
    if fz.exists():
        F = json.loads(fz.read_text(encoding="utf-8"))["folds"]
        for key, run in (("A_only", "v10 v7 features only (v9 split)"), ("B_only", "v10 v9 d features only (v9 split)"),
                         ("mean", "v10 fused (mean of both scores)")):
            for f in F.values():
                h = f["held_out"]
                if not h:
                    continue
                o1, o5 = f["results"]["op1"][key], f["results"]["op5"][key]
                ref = F["all_families_reference"]["results"]["op1"][key]["families"].get(h, {}).get("recall")
                fam_rows.append({"dataset": "CICIDS2017", "run": run, "family": h, "test_rows": o1["families"][h]["n"],
                                 "seen_recall_1pct": ref, "unseen_recall_1pct": o1["families"][h]["recall"],
                                 "unseen_fpr_1pct": o1["fpr"], "unseen_recall_5pct": o5["families"][h]["recall"],
                                 "unseen_fpr_5pct": o5["fpr"]})
                if key == "mean":
                    for src, lab in ((None, "1 source (original)"), ("sources_10", "10 sources"),
                                     ("sources_unique", "new source per flow")):
                        r = f["results"] if src is None else f["alt"][src]
                        fam_rows.append({"dataset": "CICIDS2017 multi-source test", "run": f"v10 fused: {lab}",
                                         "family": h, "test_rows": r["op1"][key]["families"][h]["n"],
                                         "seen_recall_1pct": None,
                                         "unseen_recall_1pct": r["op1"][key]["families"][h]["recall"],
                                         "unseen_fpr_1pct": r["op1"][key]["fpr"],
                                         "unseen_recall_5pct": r["op5"][key]["families"][h]["recall"],
                                         "unseen_fpr_5pct": r["op5"][key]["fpr"]})
            for data, unseen in (("seen", False), ("unseen", True)):
                for label, op in (("1% FPR, supervised", "op1"), ("5% FPR, supervised", "op5")):
                    tp = n = fp = N = 0
                    for f in F.values():
                        h = f["held_out"]
                        if bool(h) != unseen:
                            continue
                        o = f["results"][op][key]
                        fams = [h] if unseen else list(o["families"])
                        tp += sum(o["families"][x]["tp"] for x in fams); n += sum(o["families"][x]["n"] for x in fams)
                        fp += round(o["fpr"] * f["test_benign_rows"]); N += f["test_benign_rows"]
                    sum_rows.append({"dataset": "CICIDS2017", "run": run, "data": data, "setting": label,
                                     "accuracy": (tp + N - fp) / (n + N), "precision": tp / (tp + fp) if tp + fp else None,
                                     "recall": tp / n, "fpr": fp / N, "note": "v10: both models on identical rows"})
    for b in BASELINES:
        sum_rows.append({**b, "setting": "documented"})
    steps = [
        {"step": "1", "name": "Leakage fix (split by exact feature vector, de-duplicated)", "status": "done" if done.get("v7 step 1 (leakage fix)") else "running"},
        {"step": "2", "name": "Connection-context features for PortScan", "status": "done" if done.get("v7 step 2 (+context features)") else ("running" if done.get("v7 step 1 (leakage fix)") else "waiting")},
        {"step": "3", "name": "Fusion with 0.2% anomaly share", "status": "done" if done.get("v7 step 1 (leakage fix)") else "waiting"},
        {"step": "4", "name": "Site calibration UNSW to CICIDS", "status": "done" if (ROOT / "runs/generalisation_v7/cross_results.json").exists() else ("running" if done.get("v7 step 2 (+context features)") else "waiting")},
        {"step": "5", "name": "Pick best variant + report", "status": "done" if (ROOT / "runs/generalisation_v7/REPORT.md").exists() else "waiting"},
        {"step": "6", "name": "Multi-source test: attack spread over 10 / 100 / 1000 fake source IPs", "status": "done" if (ROOT / "runs/generalisation_v8/multisource_results.json").exists() else "running"},
        {"step": "7", "name": "Joint training on CICIDS2017 + UNSW-NB15 (17 common features)", "status": "done" if joint_complete() else ("running" if (ROOT / "runs/generalisation_v8/multisource_results.json").exists() else "waiting")},
        {"step": "8", "name": "Joint model with a separate threshold per dataset (fair FPR comparison)", "status": "done" if (js.exists() and json.loads(js.read_text(encoding="utf-8")).get("complete")) else ("running" if joint_complete() else "waiting")},
        {"step": "10", "name": "Fusion: average of the v7-feature and v9 d-feature model scores", "status": "done" if (ROOT / "runs/generalisation_v10/fusion_results.json").exists() else "waiting"},
        {"step": "9", "name": "Destination-side context features (distinct ports / sources per target host) + multi-source re-test", "status": "done" if (ROOT / "runs/generalisation_v9/cicids_d_results.json").exists() else ("running" if (ROOT / "runs/generalisation_v9/protocol.json").exists() else "waiting")},
    ]
    steps.sort(key=lambda r: int(r["step"]))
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
