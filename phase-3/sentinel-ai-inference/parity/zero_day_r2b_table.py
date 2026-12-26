"""Zero-day round 2b final table (pre-registered in ZERO_DAY_ROUNDS.md, section R2b).

Set ctu_r2b: three full CTU-13 botnet-only captures (recall) and three CTU-Normal captures (false alarms).
"fixed": each model's own threshold.  "site": per normal capture, threshold = the model's false-alarm budget quantile
of that capture's Normal flows in its first 25% of time; false alarms counted on the remaining 75%; recall on the bot
captures at the median of the three normal-capture thresholds. "fixed" false alarms use the same 75% part.
Owner-network numbers (FPR, lab steps) are the R2 ones (same models, same data) from zero_day_r2_table.json.
Output: zero_day_r2b_table.json / .md.  Usage (Phase 2 venv): python zero_day_r2b_table.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_sets as Z  # noqa: E402
from zero_day_r2_table import BUDGET, CAL_FRAC, alert, rate, scores, site_thr  # noqa: E402

COLS = ["Src IP", "Dst IP", "Timestamp"]


def main():
    df = Z.load("ctu_r2b", usecols=lambda c: c.strip() in COLS)
    files = df["_file"].to_numpy()
    att, ben, t = df["attack"].to_numpy(), df["benign"].to_numpy(), df["_t"]
    S = scores("ctu_r2b", len(df))
    normals = [k for k, v in Z.R2B.items() if v[1] == "benign"]
    bots = [k for k, v in Z.R2B.items() if v[1] == "attack"]
    cal = np.zeros(len(df), bool)
    test = np.zeros(len(df), bool)
    for k in normals:
        m = files == k
        tm = t[m & ben]
        cut = tm.min() + (tm.max() - tm.min()) * CAL_FRAC
        cal |= m & ben & (t <= cut).to_numpy()
        test |= m & ben & (t > cut).to_numpy()
    r2 = json.loads((HERE / "zero_day_r2_table.json").read_text(encoding="utf-8"))["results"]
    variants = {m: [m] for m in ("v11j", "v11u", "v11m", "beacon2")}
    variants.update({f"{m}+beacon2": [m, "beacon2"] for m in ("v11j", "v11u", "v11m")})
    res = {"pre_registration": "ZERO_DAY_ROUNDS.md R2b", "flows": int(len(df)),
           "labelled": {k: {"attack": int((att & (files == k)).sum()), "benign": int((ben & (files == k)).sum()),
                            "excluded": int((~att & ~ben & (files == k)).sum())} for k in Z.R2B},
           "results": {}}
    for vname, parts in variants.items():
        if any(p not in S for p in parts):
            continue
        for mode in ("fixed", "site"):
            al = np.zeros(len(df), bool)
            thr_used = {}
            for p in parts:
                sc, thr, op = S[p]
                if mode == "fixed":
                    al |= alert(sc, thr, op)
                    thr_used[p] = thr
                else:
                    ths = {}
                    for k in normals:
                        m = files == k
                        ths[k] = site_thr(sc, cal & m, BUDGET[p], op)
                        al[m] |= alert(sc[m], ths[k], op)
                    med = float(np.median(list(ths.values())))
                    for k in bots:
                        m = files == k
                        al[m] |= alert(sc[m], med, op)
                    thr_used[p] = {"normal_files": ths, "bot_files_median": med}
            row = {"botnet_recall": rate((al & att).sum(), att.sum()),
                   "normal_fpr_test_part": rate((al & test).sum(), test.sum()),
                   "per_capture": {k: (rate((al & att & (files == k)).sum(), (att & (files == k)).sum()) if k in bots
                                       else rate((al & test & (files == k)).sum(), (test & (files == k)).sum()))
                                   for k in Z.R2B},
                   "thresholds": thr_used}
            o = r2.get(f"{vname} [{mode}]", {})
            row["owner_pooled_fpr_R2"] = o.get("owner_pooled_fpr")
            row["lab_steps_R2"] = o.get("lab21", {}).get("lab_steps_caught") if isinstance(o.get("lab21"), dict) else None
            res["results"][f"{vname} [{mode}]"] = row
    (HERE / "zero_day_r2b_table.json").write_text(json.dumps(res, indent=2, default=float), encoding="utf-8")
    pc = lambda d: "-" if not d or d.get("pct") is None else f"{d['pct']}%"  # noqa: E731
    lines = ["| Candidate | Botnet recall (pooled) | Neris / Donbot / Qvod | Normal FPR (pooled) | N20 / N24 / N26 | "
             "Owner FPR | Lab steps | Finish line |", "|" + "---|" * 8]
    for k, r in res["results"].items():
        rec, fpr, own, lab = r["botnet_recall"], r["normal_fpr_test_part"], r["owner_pooled_fpr_R2"], r["lab_steps_R2"] or []
        ok = (rec["pct"] or 0) > 95 and fpr["pct"] is not None and fpr["pct"] < 5 and own and own["pct"] < 5 and len(lab) == 5
        lines.append(f"| {k} | {pc(rec)} | {' / '.join(pc(r['per_capture'][b]) for b in bots)} | {pc(fpr)} | "
                     f"{' / '.join(pc(r['per_capture'][n]) for n in normals)} | {pc(own)} | {', '.join(lab) or '-'} | "
                     f"{'MET' if ok else 'no'} |")
    (HERE / "zero_day_r2b_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(res["labelled"]))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
