"""Re-score the 21 Dec 2026 lab attack capture with every v11 shadow bundle, without re-running Java CICFlowMeter.

Reads the Java flow CSV and the v4 scores written by score_pcap_java.py (same rows, same order), adds the v11 scores
of each bundle exactly as score_pcap_java.add_v11_shadow does (context over the whole flow stream ordered by start),
and reports per timeline window: attacker<->victim flows, alerts, first-alert delay; benign window: alert rate on all
flows with Wilson 95% intervals. Frozen v4 is not re-run (its scores come from the earlier scored CSV).

A5 note: the capture clock was 299 s behind the Kali clock for A5 (packets seen 299 s after the Kali time), so A5 is
also reported with its window moved by +299 s.
Usage (Phase 2 venv): python lab_rescore.py FLOW_CSV SCORED_CSV TIMELINE_JSON OUT_JSON
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
for p in (P3, HERE, ML):
    sys.path.insert(0, str(p))
from exporter_parity import IMPROVED_TO_V4  # noqa: E402
from v11_shadow import V11Shadow  # noqa: E402
import generalisation_v6 as G  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402

BUNDLES = {"v11n op1 (live shadow)": (ML / "runs" / "cicids_v11n_live" / "bundle_monthu", "op1"),
           "v11j java5 (previous shadow)": (ML / "runs" / "cicids_v11j_live" / "bundle_all", None)}
A5_SHIFT_S = 299


def wilson(k, n):
    lo, hi = G.wilson(k, n) if n else (None, None)
    return [None if lo is None else round(100 * lo, 3), None if hi is None else round(100 * hi, 3)]


def v11_scores(flows: pd.DataFrame, ctx: np.ndarray, sh: V11Shadow) -> np.ndarray:
    cols = list(dict.fromkeys(sh.flow_features + ["Total Fwd Packets", "Total Backward Packets",
                                                  "Total Length of Fwd Packets", "Total Length of Bwd Packets"]))
    num = flows[cols].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    ok = num.notna().all(axis=1).to_numpy()
    recs = [sh.adapt(r) for r in num.fillna(0.0).to_dict("records")]
    M = np.hstack([np.array([[r[c] for c in sh.flow_features] for r in recs], dtype="float64"), ctx])
    return np.where(ok, sh.score_matrix(M)["score"], np.nan)


def main():
    flow_csv, scored_csv, tl_path, out = sys.argv[1:5]
    df = pd.read_csv(flow_csv, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=IMPROVED_TO_V4)
    sc = pd.read_csv(scored_csv, low_memory=False)
    if len(sc) != len(df) or not (sc["Flow ID"].astype(str).values == df["Flow ID"].astype(str).values).all():
        raise SystemExit("scored CSV rows do not match the flow CSV")
    t = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    ts = t.dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    src, dst = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(df["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(df["Destination Port"], errors="coerce").fillna(0).to_numpy()
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts), V9.dst_context(src, dst, dp, ts)])

    alerts = {"v4 (frozen, alert decision)": sc["alert"].astype(str).str.lower().eq("true").to_numpy()}
    models = {"v4 (frozen, alert decision)": {"threshold": None}}
    for name, (folder, op) in BUNDLES.items():
        sh = V11Shadow(folder, op)
        s = v11_scores(df, ctx, sh)
        alerts[name] = np.nan_to_num(s, nan=-1.0) >= sh.threshold
        models[name] = {"bundle": f"{folder.parent.name}/{folder.name}", "operating_point": sh.op,
                        "threshold": sh.threshold, "flows_not_scored": int(np.isnan(s).sum())}

    tl = json.load(open(tl_path, encoding="utf-8-sig"))
    a, v = tl["attacker_ip"], tl["victim_ip"]
    pair = ((src == a) & (dst == v)) | ((src == v) & (dst == a))
    windows = list(tl["windows"])
    a5 = [w for w in windows if w["name"].startswith("A5")]
    for w in a5:
        windows.append({**w, "name": w["name"] + f" (+{A5_SHIFT_S} s capture clock)",
                        "start_utc": str(pd.Timestamp(w["start_utc"]) + pd.Timedelta(seconds=A5_SHIFT_S)),
                        "end_utc": str(pd.Timestamp(w["end_utc"]) + pd.Timedelta(seconds=A5_SHIFT_S))})
    res = []
    for w in windows:
        s0, e0 = pd.Timestamp(w["start_utc"]), pd.Timestamp(w["end_utc"])
        inw = ((t >= s0) & (t <= e0)).to_numpy()
        r = {"name": w["name"], "attack": bool(w["attack"]), "flows_all": int(inw.sum()),
             "flows_attacker_victim": int((inw & pair).sum()), "models": {}}
        for m, al in alerts.items():
            if w["attack"]:
                hit = inw & pair & al
                first = t[hit].min()
                r["models"][m] = {"alerts_attacker_victim": int(hit.sum()), "detected": bool(hit.any()),
                                  "seconds_to_first_alert": None if pd.isna(first) else round((first - s0).total_seconds(), 1)}
            else:
                k, n = int((inw & al).sum()), int(inw.sum())
                r["models"][m] = {"alerts_all": k, "alert_rate_pct": round(100 * k / max(1, n), 3), "wilson95_pct": wilson(k, n)}
        res.append(r)
    nonpair = ~pair
    whole = {m: {"alerts": int(al.sum()), "non_attacker_flows": int(nonpair.sum()),
                 "non_attacker_alerts": int((al & nonpair).sum()),
                 "non_attacker_alert_rate_pct": round(100 * (al & nonpair).sum() / max(1, nonpair.sum()), 3),
                 "wilson95_pct": wilson(int((al & nonpair).sum()), int(nonpair.sum()))} for m, al in alerts.items()}
    outd = {"capture_flows": int(len(df)), "attacker_ip": a, "victim_ip": v, "models": models,
            "whole_capture": whole, "windows": res,
            "note": "non-attacker flows are treated as benign (the lab Wi-Fi had other users; not ground truth)."}
    Path(out).write_text(json.dumps(outd, indent=2), encoding="utf-8")
    print(json.dumps(outd, indent=1))


if __name__ == "__main__":
    main()
