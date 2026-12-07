"""Build runs/option1_v1/results.json (merged) and REPORT.md from the Option 1 result files (RESEARCH ONLY).

The verdict section is read from runs/option1_v1/VERDICT.md (written by hand after reading the numbers).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "option1_v1"
KINDS = [("robust", "strict-10"), ("relaxed", "relaxed-38"), ("all72", "all-72 (ablation)")]
PAT = "precision_at_0.01_prevalence"


def j(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def p(v):
    return "n/a" if v is None else f"{100 * v:.2f}%"


def f3(v):
    return "n/a" if v is None else f"{v:.3f}"


def cell(m):
    return f"{p(m['recall'])} / {p(m['fpr'])} / {f3(m['f1'])} / {p(m.get(PAT))}"


def main() -> int:
    protocol = j(RUN / "protocol.json")
    sel = j(RUN / "feature_selection.json")
    res = {k: {st: j(RUN / f"results_{st}_{k}.json") for st in ("internal", "external")
               if (RUN / f"results_{st}_{k}.json").exists()} for k, _ in KINDS}
    # SSDP appendix (same frozen design, run after its download finished) merged into the external tables
    appendix = {}
    for k, _ in KINDS:
        ap = RUN / "ssdp_appendix" / f"results_external_{k}.json"
        if ap.exists() and "external" in res[k]:
            a = j(ap)
            appendix[k] = {"complete": a.get("complete"), "code_deviations_from_protocol": a.get("code_deviations_from_protocol"),
                           "final_fit_identical": {kk: vv for kk, vv in a.get("final_fit", {}).items() if kk != "fit_seconds"} == {kk: vv for kk, vv in res[k]["external"].get("final_fit", {}).items() if kk != "fit_seconds"}}
            for c, ev in a["folds"].items():
                ev["appendix"] = True
                res[k]["external"]["folds"][c] = ev
    v5 = j(ROOT / "runs" / "cicids_lodo_v5_candidate" / "results.json")
    cy = j(ROOT / "runs" / "cse2018_crossyear_v1" / "results.json")
    merged = {"module": "phase2-option1-v1", "status": protocol["status"], "protocol_frozen_utc": protocol["frozen_utc"],
              "results": res, "ssdp_appendix": appendix, "complete": all(r.get("complete") for k in res for r in res[k].values())}
    (RUN / "results.json").write_text(json.dumps(merged, indent=1, default=float), encoding="utf-8")

    L = ["# Phase 2 Option 1 - robust features, balanced 2017+2018 training, pre-registered external test, site adaptation",
         "", f"Status: **{protocol['status']}**. Protocol frozen {protocol['frozen_utc']} (before any model in this study was "
         "trained). Cells are **recall / FPR / F1 / precision at 1% prevalence** of the fused decision (supervised OR "
         "IsolationForest), threshold rule: fused day-weighted validation FPR <= 5% on training days.", "",
         "'Unseen' = normaliser from pooled benign TRAINING rows (primary). 'Adapted' = normaliser and thresholds refit "
         "on 1% / 5% of the target capture's BENIGN rows only (no attack labels), evaluated on the remaining rows; "
         "reported separately, never mixed with 'unseen'.", ""]
    if (RUN / "VERDICT.md").exists():
        L += [(RUN / "VERDICT.md").read_text(encoding="utf-8").strip(), ""]

    # ---- step 1
    L += ["## Step 1 - robust feature selection (benign rows only)", "",
          f"Rule: keep if KS(original vs corrected CICFlowMeter, 2017 benign) <= {sel['rule']['ks_extractor_max']} AND "
          f"KS(2017 vs 2018 benign) <= {sel['rule']['ks_year_max']}; top-up to {sel['rule']['min_features']}. "
          "A-priori excluded categories: " + ", ".join(f"{k} ({len(v)})" for k, v in sel["rule"]["excluded_categories"].items()) + ".", "",
          f"**Strict selection ({sel['selected_count']}):** " + ", ".join(sel["selected"]), "",
          f"**Relaxed sensitivity (KS <= {protocol['features']['sensitivity_relaxed']['ks_limit_both']}, "
          f"{len(protocol['features']['sensitivity_relaxed']['features'])}):** " +
          ", ".join(protocol['features']['sensitivity_relaxed']['features']), "",
          "| Feature | Kind | KS extractor | KS 2017->2018 | KS original-2017 vs 2018 | Decision |", "|---|---|---:|---:|---:|---|"]
    for f, s in sorted(sel["stats"].items(), key=lambda kv: max(kv[1]["ks_extractor"], kv[1]["ks_year"])):
        L.append(f"| {f} | {s['kind']} | {s['ks_extractor']:.3f} | {s['ks_year']:.3f} | {s['ks_network_same_extractor']:.3f} | {sel['reasons'][f]} |")

    # ---- step 2
    def internal_table(days, baseline_cols):
        hdr = "| Held-out day | " + " | ".join(n for _, n in KINDS) + " | " + " | ".join(h for h, _ in baseline_cols) + " |"
        out = [hdr, "|---|" + "---:|" * (len(KINDS) + len(baseline_cols))]
        for d in days:
            row = [d]
            for k, _ in KINDS:
                ev = res[k].get("internal", {}).get("folds", {}).get(d)
                row.append(cell(ev["unseen"]["fused"]) if ev else "n/a")
            for _, fn in baseline_cols:
                row.append(fn(d))
            out.append("| " + " | ".join(row) + " |")
        return out

    def v5cell(d):
        m = v5["folds"][d]["v5_candidate"]
        return f"{p(m['recall'])} / {p(m['fpr'])} / {f3(m['f1'])}"

    def v4cell(d):
        m = v5["folds"][d]["v4_same_rows"]
        return f"{p(m['recall'])} / {p(m['fpr'])} / {f3(m['f1'])}"

    def cy_cell(exp):
        return lambda d: cell(cy[exp][d]["supervised"]) if d in cy.get(exp, {}) else "n/a"

    d17 = ["monday", "tuesday", "wednesday", "thursday", "friday"]
    d18 = ["cse_14-02", "cse_15-02", "cse_16-02", "cse_21-02", "cse_23-02", "cse_02-03"]
    L += ["", "## Step 2 - balanced 2017+2018 training (unseen, primary)", "",
          "### Leave-one-2017-day-out (training: other 2017 days + all six 2018 days)", ""]
    L += internal_table(d17, [("2017+2018 unbalanced, 72 f. (B1)", cy_cell("B1")), ("v5 (2017 only; rec/FPR/F1)", v5cell),
                              ("v4 frozen (rec/FPR/F1)", v4cell)])
    L += ["", "### Leave-one-2018-day-out (training: all 2017 + other five 2018 days)", ""]
    L += internal_table(d18, [("2017+2018 unbalanced, 72 f. (B2)", cy_cell("B2")), ("v5 2017-only -> 2018 (A)", cy_cell("A"))])

    # ---- step 3
    ext = ["portmap", "drdos_dns", "drdos_ldap", "drdos_ntp", "drdos_ssdp"]
    L += ["", "## Step 3 - pre-registered external test (CICDDoS2019; evaluated once, never tuned)", "",
          "| Capture | Rows (benign / attack kept) | " + " | ".join(n for _, n in KINDS) +
          " | v5 stored (rec/FPR/F1/P@1%) | v4 frozen (rec/FPR/F1/P@1%) |", "|---|---|" + "---:|" * (len(KINDS) + 2)]
    for c in ext:
        evs = {k: res[k].get("external", {}).get("folds", {}).get(c) for k, _ in KINDS}
        any_ev = next((e for e in evs.values() if e), None)
        if not any_ev:
            L.append(f"| {c} | not run |" + " |" * (len(KINDS) + 2))
            continue
        kc = any_ev["data"]["kept_label_counts"]
        ben = kc.get("BENIGN", 0)
        rows = f"{ben:,} / {sum(v for k, v in kc.items() if k != 'BENIGN'):,}"
        cells = [cell(e["unseen"]["fused"]) if e else "n/a" for e in evs.values()]
        r = evs["robust"] or {}
        b5, b4 = r.get("baseline_v5_stored"), r.get("baseline_v4_frozen")
        cname = c + (" (appendix*)" if any(e and e.get("appendix") for e in evs.values()) else "")
        L.append(f"| {cname} | {rows} | " + " | ".join(cells) + f" | {cell(b5) if b5 else 'n/a'} | {cell(b4) if b4 else 'n/a'} |")
    if appendix:
        L += ["", "\\* DrDoS_SSDP was still downloading when the external test started, so it was scored afterwards with the "
              "identical frozen design (option1_run_external_subset.py, code unchanged; final-model thresholds and validation statistics, excluding wall-clock fit time, identical "
              f"to the main run: {all(v['final_fit_identical'] for v in appendix.values())}). It was pre-registered in "
              "protocol.json and scored once.", ""]
    b3 = cy.get("B3_portmap")
    if b3:
        L += ["", f"Reference: earlier 2017+2018 unbalanced 72-feature model with per-capture normalisation (B3) on Portmap: "
              f"{cell(b3['supervised'])}.", ""]
    L += ["FPR on these captures rests on few benign rows; 95% Wilson intervals of the fused FPR (unseen):", ""]
    for c in ext:
        parts = []
        for k, n in KINDS:
            e = res[k].get("external", {}).get("folds", {}).get(c)
            if e:
                lo, hi = e["unseen"]["fused"]["fpr_wilson95"]
                parts.append(f"{n} {p(lo)}-{p(hi)}")
        if parts:
            L.append(f"- {c}: " + "; ".join(parts))

    # ---- step 4
    L += ["", "## Step 4 - site adaptation ('adapted', reported separately from 'unseen')", "",
          "Mean (sd) over repeats; calibration = random benign rows of the target; evaluation on all remaining rows.", "",
          "| Feature set | Test set | Unseen rec / FPR | Adapted 1%: rec / FPR / P@1% | Adapted 5%: rec / FPR / P@1% | Calibration benign rows (1% / 5%) |",
          "|---|---|---:|---:|---:|---|"]
    for k, n in KINDS:
        for st in ("internal", "external"):
            for c, ev in res[k].get(st, {}).get("folds", {}).items():
                u = ev["unseen"]["fused"]
                a = []
                for fr in ("1%", "5%"):
                    s = ev["adapted"][fr]["summary"]
                    if s["fpr"] is None:
                        a.append("n/a")
                        continue
                    rec = f"{p(s['recall']['mean'])} ({100 * s['recall']['sd']:.1f})" if s["recall"] else "n/a"
                    pr = p(s[PAT]["mean"]) if s.get(PAT) else "n/a"
                    a.append(f"{rec} / {p(s['fpr']['mean'])} ({100 * s['fpr']['sd']:.1f}) / {pr}")
                cal = " / ".join(str(ev["adapted"][fr]["summary"]["calibration_benign_rows"][0]) for fr in ("1%", "5%"))
                L.append(f"| {n} | {c} | {p(u['recall'])} / {p(u['fpr'])} | {a[0]} | {a[1]} | {cal} |")

    # ---- secondary + per-label
    L += ["", "## Secondary - transductive per-capture normalisation (label-free, v5 convention)", "",
          "| Feature set | Test set | recall / FPR / F1 / P@1% |", "|---|---|---:|"]
    for k, n in KINDS:
        for st in ("internal", "external"):
            for c, ev in res[k].get(st, {}).get("folds", {}).items():
                L.append(f"| {n} | {c} | {cell(ev['transductive']['fused'])} |")
    L += ["", "## Per-label recall (unseen, fused)", "", "| Feature set | Test set | Label | Rows | Recall | Unseen family? |",
          "|---|---|---|---:|---:|---|"]
    for k, n in KINDS:
        for st in ("internal", "external"):
            for c, ev in res[k].get(st, {}).get("folds", {}).items():
                for lab, r in ev["unseen"]["family_recall_fused"].items():
                    L.append(f"| {n} | {c} | {lab} | {r['rows']:,} | {p(r['recall'])} | {'yes' if lab in ev['unseen_family_labels'] else ''} |")
    L += ["", "## Reproducibility", "",
          "- Code: option1_lib.py, option1_data.py, option1_select_features.py, option1_protocol.py, option1_train_eval.py, option1_report.py, download_ddos2019_option1.py; tests: tests/test_option1_lib.py.",
          "- Code SHA-256 at freeze vs at run: " + "; ".join(
              f"{n}/{st}: {'identical' if not r.get('code_deviations_from_protocol') else 'DEVIATION ' + str(r['code_deviations_from_protocol'])}"
              for k, n in KINDS for st, r in res[k].items()),
          "- Data (gitignored): corrected CICIDS2017; CSE-CIC-IDS2018 processed CSVs (6 days); CICDDoS2019 mirror "
          "baalajimaestro/CICDDoS2019 (SHA-256 matched to mirror LFS), see data/external_ddos2019_option1/download_manifest.json.",
          "- v4 (runs/cicids_hybrid_v4, models/), v5 and Phase 4 artefacts were only read."]
    (RUN / "REPORT.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("wrote REPORT.md and results.json; complete =", merged["complete"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
