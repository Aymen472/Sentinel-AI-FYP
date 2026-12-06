"""Option 1 data loaders (RESEARCH ONLY). Read-only access to the gitignored CSVs under data/.

All loaders return raw (un-normalised) v4-named columns for the requested raw column list, keeping only rows whose
requested columns are all finite, plus labels and a grouping key for the grouped validation split.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

import train_cicids_lodo_v5_candidate as V5
import train_cse2018_crossyear_v1 as C

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DAYS_2017 = [d for d, _ in V5.DAYS]
DAYS_2018 = C.DAYS_2018
V4_TO_IMPROVED = {v: k for k, v in V5.IMPROVED_TO_V4.items()}

# Pre-registered external captures (CICDDoS2019, 01-12 = first day; Portmap from 03-11 already on disk)
DDOS_MIRROR = "baalajimaestro/CICDDoS2019"
DDOS_DIR = DATA / "external_ddos2019_option1"
EXTERNAL = {
    "portmap": DATA / "external_ddos2019_portmap_v1" / "Portmap.csv",
    "drdos_dns": DDOS_DIR / "DrDoS_DNS.csv",
    "drdos_ldap": DDOS_DIR / "DrDoS_LDAP.csv",
    "drdos_ntp": DDOS_DIR / "DrDoS_NTP.csv",
    "drdos_ssdp": DDOS_DIR / "DrDoS_SSDP.csv",
}
EXTERNAL_MAX_ATTACK = 200_000  # attack rows kept per external file (uniform random); all benign rows kept


def _finite(df: pd.DataFrame):
    A = df.apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
    return A, np.isfinite(A).all(axis=1)


def load_2017_day(name: str, raw_cols, benign_only=False):
    use = [V4_TO_IMPROVED.get(c, c) for c in raw_cols]
    df = pd.read_csv(DATA / "cicids2017_improved" / f"{name}.csv", usecols=list(dict.fromkeys(use + ["Label", "Flow ID"])),
                     low_memory=False)
    df.columns = df.columns.str.strip()
    lab = df["Label"].astype(str).str.strip().to_numpy()
    attempted = np.char.find(np.char.lower(lab.astype(str)), "attempted") >= 0
    A, fin = _finite(df[use])
    keep = fin & ~attempted
    if benign_only:
        keep &= lab == "BENIGN"
    flow = df["Flow ID"].astype(str).to_numpy()[keep]
    info = {"raw_rows": int(len(df)), "attempted_excluded": int(attempted.sum()),
            "nonfinite_excluded": int((~fin & ~attempted).sum()), "kept_rows": int(keep.sum())}
    return A[keep].astype("float32"), lab[keep].astype(object), flow, info


def load_2017_original_benign(raw_cols):
    """Original CICFlowMeter extraction (cicids_dev.csv, v4 training contract) - benign rows only."""
    df = pd.read_csv(DATA / "cicids_dev.csv", low_memory=False)
    df.columns = df.columns.str.strip()
    lab = df["Label"].astype(str).str.strip().to_numpy()
    A, fin = _finite(df[list(raw_cols)])
    keep = fin & (lab == "BENIGN")
    return A[keep].astype("float32")


def load_2018_day(path: Path, raw_cols, rng, max_benign, max_attack, benign_only=False):
    cols = [C.MAP_2018[c] for c in raw_cols]
    use = list(dict.fromkeys(cols + ["Dst Port", "Timestamp", "Label"]))
    parts, labs, grps = [], [], []
    header_rows = 0
    for ch in pd.read_csv(path, usecols=use, chunksize=200_000, low_memory=False):
        ch.columns = ch.columns.str.strip()
        lab = ch["Label"].astype(str).str.strip()
        hdr = lab.eq("Label").to_numpy()
        header_rows += int(hdr.sum())
        ch, lab = ch.loc[~hdr], lab[~hdr]
        lab = np.where(lab.str.upper().eq("BENIGN"), "BENIGN", lab.to_numpy())
        A, fin = _finite(ch[cols])
        if benign_only:
            fin &= lab == "BENIGN"
        parts.append(A[fin].astype("float32"))
        labs.append(lab[fin])
        grps.append((ch["Timestamp"].astype(str) + "|" + ch["Dst Port"].astype(str)).to_numpy()[fin])
    X = np.concatenate(parts); lab = np.concatenate(labs).astype(object); grp = np.concatenate(grps)
    del parts, labs, grps
    full = {k: int(v) for k, v in pd.Series(lab).value_counts().items()}
    idx = []
    for k in sorted(full):
        m = np.flatnonzero(lab == k)
        cap = max_benign if k == "BENIGN" else max_attack
        idx.append(rng.choice(m, size=min(cap, len(m)), replace=False))
    idx = np.sort(np.concatenate(idx))
    info = {"file": path.name, "finite_rows": int(len(lab)), "repeated_header_rows_dropped": header_rows,
            "full_label_counts": full, "sampled_rows": int(len(idx))}
    return X[idx], lab[idx], grp[idx], info


def count_labels(path: Path):
    counts = {}
    for ch in pd.read_csv(path, usecols=lambda c: c.strip() == "Label", chunksize=500_000, low_memory=False):
        s = ch.iloc[:, 0].astype(str).str.strip().value_counts()
        for k, v in s.items():
            counts[k] = counts.get(k, 0) + int(v)
    return counts


def load_external(path: Path, raw_cols, rng, max_attack=EXTERNAL_MAX_ATTACK, extra_cols=()):
    """CICDDoS2019 CSV (original CICFlowMeter-V3 names with leading spaces). Keeps ALL benign rows and a uniform random
    sample of at most `max_attack` attack rows (decided per file from a label-count pass, before any scoring).
    extra_cols: additional v4 columns returned in a dict (e.g. for v4/v5 baselines)."""
    counts = count_labels(path)
    n_attack = sum(v for k, v in counts.items() if k.upper() != "BENIGN" and k != "Label")
    p = min(1.0, max_attack / n_attack) if n_attack else 1.0
    want = list(dict.fromkeys(list(raw_cols) + list(extra_cols)))
    parts, labs = [], []
    for ch in pd.read_csv(path, usecols=lambda c: c.strip() in set(want) | {"Label"}, chunksize=300_000,
                          low_memory=False):
        ch.columns = ch.columns.str.strip()
        ch = ch.loc[:, ~ch.columns.duplicated()]
        lab = ch["Label"].astype(str).str.strip()
        lab = np.where(lab.str.upper().eq("BENIGN"), "BENIGN", lab.to_numpy())
        keep = (lab == "BENIGN") | (rng.random(len(lab)) < p)
        keep &= lab != "Label"
        A, fin = _finite(ch[want])
        keep &= fin
        parts.append(A[keep].astype("float32"))
        labs.append(lab[keep])
    X = np.concatenate(parts); lab = np.concatenate(labs).astype(object)
    info = {"file": path.name, "full_label_counts": counts, "attack_sampling_probability": p,
            "kept_rows": int(len(lab)), "kept_label_counts": {k: int(v) for k, v in pd.Series(lab).value_counts().items()}}
    return X, want, lab, info


def as_raw(X, cols):
    """Column dict view for option1_lib.compute_features."""
    return {c: X[:, i] for i, c in enumerate(cols)}
