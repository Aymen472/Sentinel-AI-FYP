"""v11 exporter adapter test on ALL labelled Friday Java-CICFlowMeter flows (read-only on every model).
Recomputes from columns that agree: Subflow Fwd Bytes = Fwd bytes/(fwd+bwd pkts); Subflow Bwd Bytes = Bwd bytes/(fwd+bwd pkts);
Down/Up Ratio = bwd pkts / fwd pkts (decimal). Variant +bulk0 also zeros the 6 bulk columns (Monday CSV share reported).
Output: parity/v11_friday_adapter_eval.json
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import v11_friday_java_eval as E  # noqa: E402

BULK = ["Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
        "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"]


def v11_adapt(df: pd.DataFrame, bulk_zero: bool) -> pd.DataFrame:
    d = df.copy()
    num = lambda c: pd.to_numeric(d[c], errors="coerce").fillna(0.0).astype("float64")  # noqa: E731
    fwd, bwd = num("Total Fwd Packets"), num("Total Backward Packets")
    tot = (fwd + bwd).replace(0, np.nan)
    d["Subflow Fwd Bytes"] = (num("Total Length of Fwd Packets") / tot).fillna(0.0)
    d["Subflow Bwd Bytes"] = (num("Total Length of Bwd Packets") / tot).fillna(0.0)
    d["Down/Up Ratio"] = (bwd / fwd.replace(0, np.nan)).fillna(0.0)
    if bulk_zero:
        for c in BULK:
            d[c] = 0.0
    return d


def main():
    G, p2, V7, V9 = E.G, E.p2, E.V7, E.V9
    mon = pd.read_csv(E.ML / "data" / "cicids2017_improved" / "monday.csv", low_memory=False, nrows=200_000)
    mon.columns = mon.columns.str.strip()
    import train_cicids_lodo_v5_candidate as V5
    mon = mon.rename(columns=V5.IMPROVED_TO_V4)
    bulk_nonzero_monday = {c: float((pd.to_numeric(mon[c], errors="coerce").fillna(0) != 0).mean()) for c in BULK}
    psh_nonzero_monday = float((pd.to_numeric(mon["Bwd PSH Flags"], errors="coerce").fillna(0) != 0).mean())
    del mon

    java = p2.load_java()
    ts = pd.to_datetime(java["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    ts_iso = ts.dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    src, dst = java["Src IP"].astype(str).to_numpy(), java["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(java["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(java["Destination Port"], errors="coerce").fillna(0).to_numpy()
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts_iso), V9.dst_context(src, dst, dp, ts_iso)])
    fam = E.label_java(java)
    cols = G.cicids_features()
    base_ok = np.isin(fam, ["Normal", "PortScan", "DDoS", "Botnet"])
    report = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "bulk_nonzero_share_monday_csv": bulk_nonzero_monday,
              "bwd_psh_nonzero_share_monday_csv": psh_nonzero_monday, "variants": {}}
    for vname, bz in (("subflow_downup", False), ("subflow_downup_bulk0", True)):
        frame = v11_adapt(java, bz)
        Xf = frame[cols].apply(pd.to_numeric, errors="coerce").to_numpy("float64")
        keep = base_ok & np.isfinite(Xf).all(axis=1)
        M = np.hstack([Xf[keep], ctx[keep]])
        fk = fam[keep]
        report["variants"][vname] = {"scored_flows": int(keep.sum())}
        for bundle in ("bundle_all", "bundle_monthu"):
            sh = E.V11Shadow(E.ML / "runs" / "cicids_v11_live" / bundle)
            s = sh.score_matrix(M)["score"]
            report["variants"][vname][bundle] = {op: E.rates(s, t, fk) for op, t in sh.cfg["thresholds"].items()}
            for op in sh.cfg["thresholds"]:
                r = report["variants"][vname][bundle][op]
                print(vname, bundle, op, "FPR", round(r["fpr"], 4), "pooled recall", round(r["pooled_recall"], 4),
                      {f: round(v["recall"], 4) for f, v in r["families"].items()})
    (HERE / "v11_friday_adapter_eval.json").write_text(json.dumps(report, indent=2, default=float), encoding="utf-8")
    print("wrote v11_friday_adapter_eval.json")


if __name__ == "__main__":
    main()
