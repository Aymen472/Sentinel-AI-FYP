"""Label official Java CICFlowMeter (98a5eba) flows of the CICIDS2017 captures for the exporter-native v11n run.

Input : phase-3/sentinel-ai-inference/parity/java_cfm_out_<day>_full/<Day>-WorkingHours.merged_Flow.csv
        (made by monday_pipeline.py / day_pipeline.py; Friday by the earlier Friday parity run)
Labels: the corrected CICIDS2017 re-extraction (data/cicids2017_improved/<day>.csv), matched on Flow ID + start minute,
        the same rule as parity/v11_friday_java_eval.py. A Java flow gets the label "DROP" (and is counted) when its key
        has no labelled twin, more than one label, or any "Attempted" label. DROP rows stay in the file because the
        context features need the whole flow stream; train_v11_live.py removes them after computing the context.
Output: data/cicids2017_java/<day>.csv with the improved CSV column names, an ISO Timestamp (Java writes day-first
        local "dd/MM/yyyy hh:mm:ss a"), a Label column, rows in flow-start order; data/cicids2017_java/labelling.json.
Usage (Phase 2 venv): python build_cicids_java_days.py [day ...]
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
PARITY = ROOT.parents[1] / "phase-3" / "sentinel-ai-inference" / "parity"
IMPROVED = ROOT / "data" / "cicids2017_improved"
OUT = ROOT / "data" / "cicids2017_java"
SOURCES = {
    "monday": PARITY / "java_cfm_out_monday_full" / "Monday-WorkingHours.merged_Flow.csv",
    "tuesday": PARITY / "java_cfm_out_tuesday_full" / "Tuesday-WorkingHours.merged_Flow.csv",
    "wednesday": PARITY / "java_cfm_out_wednesday_full" / "Wednesday-WorkingHours.merged_Flow.csv",
    "thursday": PARITY / "java_cfm_out_thursday_full" / "Thursday-WorkingHours.merged_Flow.csv",
    "friday": PARITY / "java_cfm_out_friday_full" / "Friday-WorkingHours.merged_Flow.csv",
}


def build(day: str) -> dict:
    j = pd.read_csv(SOURCES[day], low_memory=False)
    j.columns = [c.strip() for c in j.columns]
    t = pd.to_datetime(j["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    bad_ts = int(t.isna().sum())
    j, t = j[t.notna()].copy(), t[t.notna()]
    j["_min"] = t.dt.floor("min")
    imp = pd.read_csv(IMPROVED / f"{day}.csv", usecols=["Flow ID", "Timestamp", "Label"], low_memory=False)
    imp["Label"] = imp["Label"].astype(str).str.strip()
    imp["_min"] = pd.to_datetime(imp["Timestamp"], errors="coerce").dt.floor("min")
    per_key = imp.groupby([imp["Flow ID"].astype(str), "_min"])["Label"].agg(lambda s: "|".join(sorted(set(s))))
    keys = pd.MultiIndex.from_arrays([j["Flow ID"].astype(str), j["_min"]])
    lab = pd.Series(per_key.reindex(keys).to_numpy(), index=j.index)
    unlabelled = lab.isna()
    mixed = lab.fillna("").str.contains("|", regex=False)
    attempted = lab.fillna("").str.contains("Attempted", case=False)
    keep = ~(unlabelled | mixed | attempted)
    out = j.drop(columns=["_min"])
    out["Timestamp"] = t.dt.strftime("%Y-%m-%d %H:%M:%S")
    out["Label"] = lab.where(keep, "DROP")
    out = out.iloc[np.argsort(t.to_numpy(), kind="stable")]
    OUT.mkdir(exist_ok=True)
    tmp = OUT / f"{day}.csv.tmp"
    out.to_csv(tmp, index=False)
    tmp.replace(OUT / f"{day}.csv")
    info = {"java_flows": int(len(j) + bad_ts), "bad_timestamp": bad_ts, "unlabelled": int(unlabelled.sum()),
            "mixed_label_key": int((mixed & ~unlabelled).sum()), "attempted": int((attempted & ~mixed).sum()),
            "kept": int(keep.sum()), "labels_kept": {k: int(v) for k, v in lab[keep].value_counts().items()}}
    print(day, json.dumps(info), flush=True)
    return info


def main():
    days = sys.argv[1:] or list(SOURCES)
    rep_f = OUT / "labelling.json"
    rep = json.loads(rep_f.read_text()) if rep_f.exists() else {"days": {}}
    for d in days:
        rep["days"][d] = build(d)
    rep.update({"updated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "rule": "Flow ID + start minute vs data/cicids2017_improved/<day>.csv; unlabelled, mixed-label and "
                        "Attempted keys are marked DROP and never used for training or testing", "exporter": "official Java CICFlowMeter, image sentinel-cicflowmeter:98a5eba"})
    rep_f.write_text(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
