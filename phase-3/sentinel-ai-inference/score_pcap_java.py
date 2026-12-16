"""Lab-test scorer: pcap -> official Java CICFlowMeter (Docker, offline) -> exporter adapter -> frozen v4 hybrid.

Use for a recorded capture (e.g. the lab attack test): flows are scored offline with the same extractor family as the
training data, so the live Python-exporter feature gap (35/79) does not apply. Frozen v4 is read-only (SHA-256 checked).
Usage (Phase 2 venv):
  python score_pcap_java.py CAPTURE.pcap[ng] OUT_DIR [--rules subflow] [--heap 2g]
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
keep = [c for c in ("Flow ID", "Src IP", "Src Port", "Dst IP", "Destination Port", "Protocol", "Timestamp", "Flow Duration") if c in df.columns]
df[keep + ["attack_score", "alert"]].to_csv(out / f"{name}_scored.csv", index=False)
after = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
summary = {"pcap": pcap.name, "flows": int(len(df)), "alerts": int(df["alert"].sum()), "threshold": eng.threshold,
           "adapter_rules": list(rules), "frozen_models_unchanged": before == after,
           "top_alert_dst": df[df["alert"]].groupby(["Dst IP", "Destination Port"]).size().sort_values(ascending=False).head(10).rename("n").reset_index().to_dict("records")
           if "Dst IP" in df.columns else []}
(out / f"{name}_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
print(json.dumps(summary, indent=2, default=str))
