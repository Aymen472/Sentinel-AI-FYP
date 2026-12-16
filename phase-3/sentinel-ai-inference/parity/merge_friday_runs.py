"""Merge two official-CICFlowMeter runs over the full CICIDS2017 Friday capture into one flow CSV.

Run A processed the whole capture but stopped (Docker ran out of memory) after flows starting at ~18:05 UTC.
Run B processed only the tail from 17:50 UTC (pcap_suffix.py). Cut point C = 18:00 UTC:
  * flows starting before C come from run A,
  * flows starting at or after C come from run B (whose first 10 minutes are a warm-up, so B has no flows cut at C).
Edge effect (documented): run-A flows that started before C and were still open when run A stopped are missing.
Usage: python merge_friday_runs.py A.csv B.csv OUT.csv
"""
import json
import sys
from pathlib import Path

import pandas as pd

a_path, b_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
CUT = pd.Timestamp("2017-07-07 18:00:00")


def load(p):
    d = pd.read_csv(p, low_memory=False, on_bad_lines="skip")
    d.columns = [c.strip() for c in d.columns]
    d["_t"] = pd.to_datetime(d["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    return d.dropna(subset=["_t"])


a, b = load(a_path), load(b_path)
m = pd.concat([a[a["_t"] < CUT], b[b["_t"] >= CUT]], ignore_index=True).drop(columns="_t")
m.to_csv(out, index=False)
info = {"run_a_rows": int(len(a)), "run_a_last_start": str(a["_t"].max()), "run_b_rows": int(len(b)),
        "run_b_first_start": str(b["_t"].min()), "cut_utc": str(CUT), "merged_rows": int(len(m)),
        "from_a": int((a["_t"] < CUT).sum()), "from_b": int((b["_t"] >= CUT).sum())}
Path(out + ".json").write_text(json.dumps(info, indent=2), encoding="utf-8")
print(json.dumps(info, indent=2))
