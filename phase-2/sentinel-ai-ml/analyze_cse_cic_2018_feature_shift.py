"""Quantify CICIDS2017-to-CSE-CIC-IDS2018 feature drift; no tuning is done."""
import hashlib
import importlib.util
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
EVAL_SCRIPT = ROOT / "evaluate_cse_cic_2018_external.py"
TRAIN_FILE = ROOT / "data" / "cicids_dev.csv"
EXTERNAL_FILE = ROOT / "data" / "external_cse_cic_ids2018" / "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv"
OUT = ROOT / "runs" / "cicids_to_cse_cic2018_v3" / "reports" / "feature_shift_diagnostic.json"
CHUNK = 25_000


def counts_for(values, inner_edges):
    values = np.asarray(values, dtype="float64")
    values = np.nan_to_num(values, nan=0.0, posinf=0.0, neginf=0.0)
    ids = np.digitize(values, inner_edges, right=False)
    return np.bincount(ids, minlength=len(inner_edges) + 1).astype("int64")


def psi(expected, actual):
    eps = 1e-6
    e = expected / max(expected.sum(), 1)
    a = actual / max(actual.sum(), 1)
    e = np.clip(e, eps, None); a = np.clip(a, eps, None)
    return float(np.sum((a - e) * np.log(a / e)))


def main():
    spec = importlib.util.spec_from_file_location("cross_eval", EVAL_SCRIPT)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    config = joblib.load(ROOT / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")
    features = [f for f in config["feature_columns"] if f != "Source Port"]
    df = pd.read_csv(TRAIN_FILE, low_memory=False); df.columns = df.columns.str.strip()
    y = (df["Label"].astype(str).str.strip() != "BENIGN").astype("int8").to_numpy()
    X = df[features].apply(pd.to_numeric, errors="coerce").replace([np.inf,-np.inf],np.nan).fillna(0)
    X, y, split, _, _ = module.exact_group_split(X,y)
    Xref = X.loc[split == "train"]
    header = pd.read_csv(EXTERNAL_FILE,nrows=0).columns.str.strip().tolist()
    source_for = {f:module.ALIASES.get(f,f) for f in features}
    expected_counts = {}; edges = {}; ref_missing = {}
    for f in features:
        raw = pd.to_numeric(Xref[f],errors="coerce").to_numpy(dtype="float64")
        ref_missing[f] = float((~np.isfinite(raw)).mean())
        clean = np.nan_to_num(raw,nan=0.0,posinf=0.0,neginf=0.0)
        qs = np.unique(np.quantile(clean,np.linspace(0,1,11)))
        inner = qs[1:-1]
        edges[f] = inner
        expected_counts[f] = counts_for(clean,inner)
    observed_counts = {f:np.zeros_like(expected_counts[f]) for f in features}
    ext_missing = {f:0 for f in features}; ext_total=0
    for chunk in pd.read_csv(EXTERNAL_FILE,chunksize=CHUNK,low_memory=False):
        chunk.columns=chunk.columns.str.strip(); ext_total+=len(chunk)
        for f in features:
            raw=pd.to_numeric(chunk[source_for[f]],errors="coerce").to_numpy(dtype="float64")
            ext_missing[f]+=int((~np.isfinite(raw)).sum())
            observed_counts[f]+=counts_for(raw,edges[f])
    results=[]
    for f in features:
        results.append({"feature":f,"psi":psi(expected_counts[f],observed_counts[f]),
                        "cicids2017_missing_rate":ref_missing[f],
                        "cse_cic_2018_missing_or_nonfinite_rate":ext_missing[f]/max(ext_total,1)})
    results.sort(key=lambda x:x["psi"],reverse=True)
    digest=hashlib.sha256()
    with EXTERNAL_FILE.open('rb') as fh:
        for block in iter(lambda:fh.read(4*1024*1024),b''):digest.update(block)
    out={"purpose":"Descriptive feature-shift diagnostic only; no threshold, weights, or model were selected using this file.",
         "training_reference":"CICIDS2017 development sample, exact-signature-grouped training partition",
         "external_file":EXTERNAL_FILE.name,"external_rows":ext_total,"external_sha256":digest.hexdigest(),
         "mapped_shared_features":len(features),"source_port_excluded":True,
         "psi_method":"10 quantile bins from CICIDS2017 training values; nonfinite values replaced with zero to match model input cleaning; PSI computed per feature.",
         "highest_shift_features":results[:25],"all_feature_results":results,
         "caveat":"PSI ranks distribution differences and does not establish which features caused classification errors. The 2018 file has already been used as a diagnostic/evaluation set and is not a pristine final test set."}
    OUT.write_text(json.dumps(out,indent=2),encoding='utf-8')
    print(json.dumps({"external_rows":ext_total,"top_15":results[:15],"saved":str(OUT)},indent=2))


if __name__=='__main__': main()
