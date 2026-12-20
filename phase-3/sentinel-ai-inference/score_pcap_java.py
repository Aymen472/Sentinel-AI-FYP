"""Lab-test scorer: pcap -> official Java CICFlowMeter (Docker, offline) -> exporter adapter -> frozen v4 hybrid.

Use for a recorded capture (e.g. the lab attack test): flows are scored offline with the same extractor family as the
training data, so the live Python-exporter feature gap (35/79) does not apply. Frozen v4 is read-only (SHA-256 checked).
Usage (Phase 2 venv):
  python score_pcap_java.py CAPTURE.pcap[ng] OUT_DIR [--rules subflow] [--heap 2g]
A second, SHADOW-ONLY opinion (v11j, see v11_shadow.py) is added as columns v11_score / v11_alert; "alert" stays v4.
Writes OUT_DIR/<name>_Flow.csv (Java), OUT_DIR/<name>_scored.csv and OUT_DIR/<name>_summary.json.
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "parity"))

ap = argparse.ArgumentParser()
ap.add_argument("pcap")
ap.add_argument("out_dir")
ap.add_argument("--rules", default="subflow", help="comma list of cicflowmeter_adapter rules; empty = raw")
ap.add_argument("--heap", default="2g")
a = ap.parse_args()
sys.argv = [sys.argv[0], "unused.csv", str(HERE / "parity" / "_unused.json")]  # parity module reads argv at import

import pandas as pd  # noqa: E402
import java_cicflowmeter_parity_v2 as p2  # noqa: E402
from cicflowmeter_adapter import adapt  # noqa: E402
from exporter_parity import IMPROVED_TO_V4  # noqa: E402

pcap = Path(a.pcap).resolve()
out = Path(a.out_dir).resolve()
out.mkdir(parents=True, exist_ok=True)
stage = out / "_in"
stage.mkdir(exist_ok=True)
name = pcap.stem
staged = stage / (name + ".pcap")  # the tool needs a .pcap extension; pcapng content is fine
if not staged.exists():
    shutil.copyfile(pcap, staged)
cmd = ["docker", "run", "--rm", "--network", "none", "--memory", "2600m", "-e", f"JAVA_TOOL_OPTIONS=-Xmx{a.heap}",
       "-v", f"{stage}:/in:ro", "-v", f"{out}:/out", "sentinel-cicflowmeter:98a5eba", f"/in/{name}.pcap", "/out"]
subprocess.run(cmd, check=True)
flow_csv = out / f"{name}.pcap_Flow.csv"

before = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
df = pd.read_csv(flow_csv, low_memory=False)
df.columns = [c.strip() for c in df.columns]
df = df.rename(columns=IMPROVED_TO_V4)
rules = tuple(r for r in a.rules.split(",") if r)
eng = p2.BatchHybrid()
s = eng.scores(adapt(df, rules) if rules else df)
df["attack_score"] = s
df["alert"] = s >= eng.threshold


def add_v11_shadow(flows):
    """Adds v11_score / v11_alert in place. Context = whole flow stream ordered by start, as in v11_friday_java_eval.py."""
    import numpy as np
    import generalisation_v7 as V7
    import generalisation_v9 as V9
    from v11_shadow import V11Shadow, adapt_exporter, default_bundle_dir
    sh = V11Shadow(default_bundle_dir(HERE.parents[1] / "phase-2" / "sentinel-ai-ml"))
    ts = pd.to_datetime(flows["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    if ts.isna().all():
        ts = pd.to_datetime(flows["Timestamp"], errors="coerce")
    ts = ts.dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    src, dst = flows["Src IP"].astype(str).to_numpy(), flows["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(flows["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(flows["Destination Port"], errors="coerce").fillna(0).to_numpy()
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts), V9.dst_context(src, dst, dp, ts)])
    cols = list(dict.fromkeys(sh.flow_features + ["Total Fwd Packets", "Total Backward Packets",
                                                  "Total Length of Fwd Packets", "Total Length of Bwd Packets"]))
    num = flows[cols].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    ok = num.notna().all(axis=1).to_numpy()
    recs = [adapt_exporter(r) for r in num.fillna(0.0).to_dict("records")]
    M = np.hstack([np.array([[r[c] for c in sh.flow_features] for r in recs], dtype="float64"), ctx])
    score = np.where(ok, sh.score_matrix(M)["score"], np.nan)  # no v11 verdict for flows with non-finite features
    flows["v11_score"] = score
    flows["v11_alert"] = ok & (score >= sh.threshold)
    both = int((flows["alert"] & flows["v11_alert"]).sum())
    return {"role": "shadow only, not the alert decision", "bundle": str(sh.dir.parent.name + "/" + sh.dir.name),
            "operating_point": sh.op, "threshold": sh.threshold, "alerts": int(flows["v11_alert"].sum()),
            "both_alert": both, "only_v4": int(flows["alert"].sum()) - both,
            "only_v11": int(flows["v11_alert"].sum()) - both, "flows_not_scored": int((~ok).sum())}


try:  # the shadow score must never break the v4 output
    v11_summary = add_v11_shadow(df)
except Exception as exc:
    v11_summary = {"error": f"{type(exc).__name__}: {exc}"[:300]}
keep = [c for c in ("Flow ID", "Src IP", "Src Port", "Dst IP", "Destination Port", "Protocol", "Timestamp", "Flow Duration") if c in df.columns]
df[keep + ["attack_score", "alert"] + [c for c in ("v11_score", "v11_alert") if c in df.columns]].to_csv(out / f"{name}_scored.csv", index=False)
after = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
summary = {"pcap": pcap.name, "flows": int(len(df)), "alerts": int(df["alert"].sum()), "threshold": eng.threshold,
           "adapter_rules": list(rules), "frozen_models_unchanged": before == after, "v11_shadow": v11_summary,
           "top_alert_dst": df[df["alert"]].groupby(["Dst IP", "Destination Port"]).size().sort_values(ascending=False).head(10).rename("n").reset_index().to_dict("records")
           if "Dst IP" in df.columns else []}
(out / f"{name}_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
print(json.dumps(summary, indent=2, default=str))
