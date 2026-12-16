"""S2 parity: official Java CICFlowMeter (Docker, commit 98a5eba) vs the 79-feature training contract.

Research tooling only: reads files, writes parity/java_cicflowmeter_parity_v1.json. Never touches a model or the live path.

What can be measured on this host (no CICIDS2017 pcaps are available, so no same-packet comparison with the training CSVs):
  A) Contract fit: do the Java CSV columns map to all 79 training features with no missing fields and no unit conversion,
     and are time features in microseconds, as in the training data?
  B) Structural signature vs the training data (cicids_dev.csv): for each feature, is it constant zero in training and
     in the exporter output? An exporter that fills a feature the training extractor always left at 0 (or the reverse)
     differs structurally from the contract.
  C) Paired agreement on the SAME packets: Java vs the team's Python extractor (sentinel-flow-candidate-v1 raw.jsonl, already
     on disk for the GeNIS captures). Same rule as the L6 study: a feature matches when >= 95% of pairs agree within 1%
     relative error (or 1e-6 absolute). Pairs: 5-tuple + start time within 1 s (the Java CSV stores whole seconds);
     strict view keeps only pairs with identical fwd/bwd packet counts.

Run (Phase 2 interpreter, from the project root):
  phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\java_cicflowmeter_parity.py
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
PROJECT = P3.parents[1]
sys.path.insert(0, str(P3))
sys.path.insert(0, str(HERE))
from flow_feature_map import CICIDS_FEATURES, TIME_UNIT_FEATURES, map_flow_to_cicids  # noqa: E402
from exporter_parity import IMPROVED_TO_V4, agree  # noqa: E402  (same tolerance rule as L6)

MATCH_FRACTION = 0.95
JAVA_DIR = HERE / "java_cfm_out"
GENIS = PROJECT / "phase-2" / "module2_release_gate_v1" / "genis_assessment_v1"
PAIRS = {  # java csv -> python extractor replay on the same pcap
    "smb_sorted": GENIS / "smb_sorted_replay" / "raw.jsonl",
    "ssh_sorted": GENIS / "ssh_sorted_replay" / "raw.jsonl",
    "background_sorted": GENIS / "background_sorted_replay" / "raw.jsonl",
}
TRAIN_CSV = PROJECT / "phase-2" / "sentinel-ai-ml" / "data" / "cicids_dev.csv"
OUT = HERE / "java_cicflowmeter_parity_v1.json"
JAVA_TO_V4 = dict(IMPROVED_TO_V4)  # the 2018+ CICFlowMeter-V4 header uses the same names as the improved re-extraction


def load_java(name: str) -> pd.DataFrame:
    df = pd.read_csv(JAVA_DIR / f"{name}.pcap_Flow.csv", low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=JAVA_TO_V4)
    # Java writes local time "dd/MM/yyyy hh:mm:ss a"; the container runs in UTC.
    df["_start"] = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", utc=True)
    return df


def load_python(path: Path) -> pd.DataFrame:
    rows, keys = [], []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            feats, _ = map_flow_to_cicids(r)  # already microseconds: no unit scaling
            rows.append(feats)
            keys.append((r["src_ip"], r["dst_ip"], int(r["src_port"]), int(r["dst_port"]), int(r["protocol"]), r["timestamp"]))
    df = pd.DataFrame(rows)
    k = pd.DataFrame(keys, columns=["Src IP", "Dst IP", "sport", "dport", "proto", "ts"])
    df = pd.concat([k, df], axis=1)
    df["_start"] = pd.to_datetime(df["ts"], utc=True, format="ISO8601")
    return df


def contract_fit(java: pd.DataFrame) -> dict:
    mapped = [c for c in CICIDS_FEATURES if c in java.columns]
    missing = [c for c in CICIDS_FEATURES if c not in java.columns]
    multi = java[java["Total Fwd Packets"] + java["Total Backward Packets"] > 1]
    med_dur = float(multi["Flow Duration"].median()) if len(multi) else None
    return {"mapped_features": len(mapped), "missing_features": missing,
            "flow_duration_median_multi_packet": med_dur,
            "time_unit": "microseconds" if med_dur and med_dur > 1000 else "unclear",
            "unit_conversion_needed": False}


def zero_signature(df: pd.DataFrame) -> dict:
    return {c: float((pd.to_numeric(df[c], errors="coerce").fillna(0) == 0).mean()) for c in CICIDS_FEATURES if c in df.columns}


def pair(java: pd.DataFrame, py: pd.DataFrame) -> pd.DataFrame:
    j = java.reset_index(drop=True).copy()
    j["_jid"] = j.index
    p = py.reset_index(drop=True).copy()
    p["_pid"] = p.index
    j["_k"] = j["Src IP"].astype(str) + "|" + j["Dst IP"].astype(str) + "|" + j["Source Port"].astype(int).astype(str) + "|" + \
        j["Destination Port"].astype(int).astype(str) + "|" + j["Protocol"].astype(int).astype(str)
    p["_k"] = p["Src IP"].astype(str) + "|" + p["Dst IP"].astype(str) + "|" + p["sport"].astype(str) + "|" + \
        p["dport"].astype(str) + "|" + p["proto"].astype(str)
    m = j[["_jid", "_k", "_start"]].merge(p[["_pid", "_k", "_start"]], on="_k", suffixes=("_j", "_p"))
    # Java stores whole seconds: the python start must fall in [java_second, java_second + 1s).
    dt = (m["_start_p"] - m["_start_j"]).dt.total_seconds()
    m = m[(dt >= -0.001) & (dt < 1.001)].copy()
    m["_dt"] = dt.abs()
    jf = j.set_index("_jid")
    pf = p.set_index("_pid")
    m["_cnt"] = (jf.loc[m["_jid"], "Total Fwd Packets"].to_numpy() - pf.loc[m["_pid"], "Total Fwd Packets"].to_numpy()).__abs__() + \
        (jf.loc[m["_jid"], "Total Backward Packets"].to_numpy() - pf.loc[m["_pid"], "Total Backward Packets"].to_numpy()).__abs__()
    m = m.sort_values(["_cnt", "_dt"])
    m = m.drop_duplicates("_jid").drop_duplicates("_pid")  # one-to-one, best candidates first
    return m


def per_feature(jv: pd.DataFrame, pv: pd.DataFrame) -> dict:
    out = {}
    for c in CICIDS_FEATURES:
        a = pd.to_numeric(jv[c], errors="coerce").fillna(0).to_numpy(float)
        b = pd.to_numeric(pv[c], errors="coerce").fillna(0).to_numpy(float)
        ok = agree(a, b)
        out[c] = {"within_tol_fraction": round(float(ok.mean()), 4), "matches": bool(ok.mean() >= MATCH_FRACTION)}
    return out


def main() -> None:
    train = pd.read_csv(TRAIN_CSV, usecols=lambda c: c.strip() in CICIDS_FEATURES, low_memory=False)
    train.columns = [c.strip() for c in train.columns]
    train_zero = zero_signature(train)

    report = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "exporter": {"tool": "official CICFlowMeter (github.com/ahlashkari/CICFlowMeter)",
                           "commit": "98a5ebad0df579cc8b43eedd3421b3ae87699901",
                           "image": "sentinel-cicflowmeter:98a5eba",
                           "base_image": "eclipse-temurin:8-jdk-jammy@sha256:1875de38138b685e8fb03963db7a4bb1427c397c6eeb46f87e9e68ef427fa1b7",
                           "mode": "offline pcap files, --network none"},
              "rule": {"rel_tol": 0.01, "abs_tol": 1e-6, "match_fraction": MATCH_FRACTION},
              "captures": {}, "limitations": [
                  "No CICIDS2017 pcap on this host: Java output is NOT compared with the training CSVs on the same packets.",
                  "Commit 98a5eba is CICFlowMeter-V4 master; the 2017 CSVs were made with an earlier version whose exact commit is not published.",
                  "Paired reference is the team's Python extractor (sentinel-flow-candidate-v1), not the live pip cicflowmeter of the 35/79 WARN.",
                  "The admin capture is .pcapng; the official Cmd only reads .pcap files, so it is not included.",
                  "GeNIS is a CyberRange testbed (2025), not CICIDS2017 traffic."]}

    all_j, all_p = [], []
    for name, pyfile in PAIRS.items():
        java = load_java(name)
        py = load_python(pyfile)
        m = pair(java, py)
        jv = java.set_index(java.index).loc[m["_jid"]].reset_index(drop=True)
        pv = py.loc[m["_pid"]].reset_index(drop=True)
        strict = (m["_cnt"].to_numpy() == 0)
        all_j.append(jv.assign(_strict=strict))
        all_p.append(pv.assign(_strict=strict))
        report["captures"][name] = {"java_flows": int(len(java)), "python_flows": int(len(py)),
                                    "paired": int(len(m)), "strict_pairs": int(strict.sum()),
                                    "contract_fit": contract_fit(java)}
        print(name, report["captures"][name])

    J = pd.concat(all_j, ignore_index=True)
    P = pd.concat(all_p, ignore_index=True)
    for view, mask in (("all_pairs", np.ones(len(J), bool)), ("strict_pairs", J["_strict"].to_numpy())):
        pf = per_feature(J[mask], P[mask])
        report[f"paired_{view}"] = {"pairs": int(mask.sum()),
                                    "features_differing": int(sum(not v["matches"] for v in pf.values())),
                                    "per_feature": pf}
        print(view, mask.sum(), "differing", report[f"paired_{view}"]["features_differing"], "/ 79")

    java_all = pd.concat([load_java(n) for n in PAIRS], ignore_index=True)
    jz, pz = zero_signature(java_all), zero_signature(P)
    sig = {}
    for c in CICIDS_FEATURES:
        t_const = train_zero[c] == 1.0
        sig[c] = {"train_zero_frac": round(train_zero[c], 4), "java_zero_frac": round(jz[c], 4), "python_zero_frac": round(pz[c], 4),
                  "java_structural_mismatch": t_const != (jz[c] == 1.0), "python_structural_mismatch": t_const != (pz[c] == 1.0)}
    report["structural_signature_vs_training"] = {
        "train_constant_zero_features": [c for c in CICIDS_FEATURES if train_zero[c] == 1.0],
        "java_mismatches": [c for c in CICIDS_FEATURES if sig[c]["java_structural_mismatch"]],
        "python_mismatches": [c for c in CICIDS_FEATURES if sig[c]["python_structural_mismatch"]],
        "per_feature": sig}
    unit = {c: {"java_median_nonzero": float(java_all[c][java_all[c] > 0].median()) if (java_all[c] > 0).any() else 0.0,
                "train_median_nonzero": float(train[c][train[c] > 0].median()) if (train[c] > 0).any() else 0.0}
            for c in TIME_UNIT_FEATURES}
    report["time_unit_check"] = unit
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("structural java", report["structural_signature_vs_training"]["java_mismatches"])
    print("structural python", report["structural_signature_vs_training"]["python_mismatches"])
    print("wrote", OUT)


if __name__ == "__main__":
    main()
