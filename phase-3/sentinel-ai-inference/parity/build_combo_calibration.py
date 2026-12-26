"""Builds ../combo_site_calibration.json for the live "v11m_combo" decider (owner decision 26 Dec 2026).

Source of the per-site thresholds: the owner's TRAIN-half benign flows of the 21 Dec lab and 23 Dec home captures
(Java CICFlowMeter): threshold per site, then the higher of the two. Budgets as in R2b/R3: v11m 1%, beacon v2 1%; low thresholds (escalation) 20%.
Also reports, with these thresholds, the false-alarm rate on the owner's held-out TEST half (without and with
escalation) and the lab steps caught, so the live setting has its own offline check.
Usage (Phase 2 venv): python build_combo_calibration.py
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import host_escalation as E  # noqa: E402
import zero_day_r3_table as R3  # noqa: E402
from zero_day_r2_table import rate  # noqa: E402

OUT = HERE.parent / "combo_site_calibration.json"
BUDGET = {"v11m": 0.01, "beacon2": 0.01}
LOW = 0.20


def q(x, b, strict):
    v = float(np.quantile(x, 1 - b, method="higher"))
    return v if strict else float(np.nextafter(v, np.inf))  # v11m alerts with ">=", beacon v2 with ">"


def main():
    sets = {n: R3.setup(n) for n in ("lab21", "home23")}
    pool = {"v11m": [], "beacon2": []}
    for d in sets.values():
        tr = d["df"]["benign"].to_numpy() & d["df"]["half"].eq("train").to_numpy()
        for p in pool:
            pool[p].append(d["S"][p][0][tr])
    # per site, then the HIGHER threshold of the two sites (same rule as the v11u/v11m validation thresholds):
    # pooling lets the 72k lab flows set the threshold, and the 884-flow home network then had 14.3% false alarms.
    per_site = {}
    for (n, d), vm, vb in zip(sets.items(), pool["v11m"], pool["beacon2"]):
        per_site[n] = {"v11m": q(vm, BUDGET["v11m"], False), "v11m_low": q(vm, LOW, False),
                       "beacon2": q(vb, BUDGET["beacon2"], True), "beacon2_low": q(vb, LOW, True),
                       "train_benign_flows": int(len(vm))}
    thr = {k: max(per_site[n][k] for n in sets) for k in ("v11m", "v11m_low", "beacon2", "beacon2_low")}
    pool = {p: np.concatenate(v) for p, v in pool.items()}
    check = {}
    for n, d in sets.items():
        sm, sb = d["S"]["v11m"][0], d["S"]["beacon2"][0]
        base = (sm >= thr["v11m"]) | (sb > thr["beacon2"])
        low = (sm >= thr["v11m_low"]) | (sb > thr["beacon2_low"])
        esc, hosts = E.escalate(d["src"], d["secs"], base, low, 20, min_frac=0.3)
        test = d["df"]["benign"].to_numpy() & d["df"]["half"].eq("test").to_numpy()
        c = {"benign_test_fpr_no_escalation": rate((base & test).sum(), test.sum()),
             "benign_test_fpr_escalation": rate((esc & test).sum(), test.sum()),
             "benign_hosts_escalated": len([h for h in hosts if h not in d["bad_hosts"]])}
        if n == "lab21":
            c["lab_steps_no_escalation"] = R3.lab_steps(d, base)
            c["lab_steps_escalation"] = R3.lab_steps(d, esc)
        check[n] = c
    cal = {"built_utc": datetime.now(timezone.utc).isoformat(),
           "source": "owner TRAIN-half benign flows, lab 21 Dec + home 23 Dec (Java CICFlowMeter), per site; "
                     "the higher of the two sites' thresholds is used; budgets v11m 1%, beacon v2 1%, low 20%",
           "train_benign_flows": int(len(pool["v11m"])),
           "v11m_bundle": "runs/cicids_v11m_live/bundle_monthu_multi", "beacon_v2_run": "runs/beacon_v2",
           "thresholds": thr, "per_site_thresholds": per_site, "offline_check_owner_test_half": check}
    OUT.write_text(json.dumps(cal, indent=2), encoding="utf-8")
    print(json.dumps(cal, indent=1, default=str)[:3000])


if __name__ == "__main__":
    main()
