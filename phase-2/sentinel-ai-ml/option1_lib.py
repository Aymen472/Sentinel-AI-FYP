"""Option 1 research helpers (RESEARCH ONLY; numpy/pandas only, no I/O, no model artefacts).

Used by option1_select_features.py and option1_train_eval.py; unit-tested in tests/test_option1_lib.py.

Contents
  * derived ratio features computed from the CICIDS2017 (v4-named) raw columns
  * the pre-declared robust-feature selection rule
  * group-balanced sample weights (equal weight per dataset, per day, per class, per attack label)
  * weighted threshold rules: anomaly at a benign FPR budget, then the supervised threshold so that the FUSED
    (supervised OR anomaly) weighted benign FPR stays within the overall budget
  * a benign-only robust normaliser (signed log1p + median/IQR) used for training days, the unseen test reference and
    site adaptation
  * Wilson score interval for small-sample FPR estimates
"""
from __future__ import annotations

import numpy as np

# ----------------------------------------------------------------------------------------------- features
# A-priori exclusion by category (physical reasoning, fixed before any data was looked at):
#   timing / rate features depend on capture clock, host load, flow time-outs and the extractor's termination logic;
#   bulk features are extractor-specific heuristics; subflow features have a different definition in the corrected
#   CICFlowMeter (Phase 3 parity study: 0-49% strict agreement); capture-specific fields were already dropped by v5.
EXCLUDED_CATEGORIES = {
    "timing": ["Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total",
               "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean",
               "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Active Mean", "Active Std", "Active Max", "Active Min",
               "Idle Mean", "Idle Std", "Idle Max", "Idle Min"],
    "rate": ["Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"],
    "bulk": ["Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk",
             "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"],
    "subflow": ["Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes"],
    "capture_specific": ["Source Port", "Destination Port", "Fwd Header Length", "Bwd Header Length",
                         "Init_Win_bytes_forward", "Init_Win_bytes_backward", "min_seg_size_forward"],
}

# Raw (v4-named) columns that remain candidates after the category exclusion.
RAW_CANDIDATES = [
    "Protocol", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "act_data_pkt_fwd",
]

# Derived ratio-type features: name -> (numerator column(s), denominator column(s)). Sums of columns allowed.
DERIVED = {
    "r_fwd_pkt_share": (["Total Fwd Packets"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_fwd_byte_share": (["Total Length of Fwd Packets"], ["Total Length of Fwd Packets", "Total Length of Bwd Packets"]),
    "r_fwd_bytes_per_pkt": (["Total Length of Fwd Packets"], ["Total Fwd Packets"]),
    "r_bwd_bytes_per_pkt": (["Total Length of Bwd Packets"], ["Total Backward Packets"]),
    "r_bytes_per_pkt": (["Total Length of Fwd Packets", "Total Length of Bwd Packets"],
                        ["Total Fwd Packets", "Total Backward Packets"]),
    "r_pkt_len_cv": (["Packet Length Std"], ["Packet Length Mean"]),
    "r_fwd_len_cv": (["Fwd Packet Length Std"], ["Fwd Packet Length Mean"]),
    "r_bwd_len_cv": (["Bwd Packet Length Std"], ["Bwd Packet Length Mean"]),
    "r_fwd_data_pkt_share": (["act_data_pkt_fwd"], ["Total Fwd Packets"]),
    "r_fin_per_pkt": (["FIN Flag Count"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_syn_per_pkt": (["SYN Flag Count"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_rst_per_pkt": (["RST Flag Count"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_psh_per_pkt": (["PSH Flag Count"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_ack_per_pkt": (["ACK Flag Count"], ["Total Fwd Packets", "Total Backward Packets"]),
    "r_fwd_max_over_mean": (["Fwd Packet Length Max"], ["Fwd Packet Length Mean"]),
    "r_max_len_over_mean": (["Max Packet Length"], ["Packet Length Mean"]),
}
# Binary indicators (ratio-free but scale-free)
INDICATORS = {
    "i_fwd_zero_payload": "Total Length of Fwd Packets",
    "i_bwd_zero_payload": "Total Length of Bwd Packets",
    "i_no_bwd_packets": "Total Backward Packets",
}

# Selection rule thresholds (pre-declared in option1_select_features.py before the statistics were computed)
KS_EXTRACTOR_MAX = 0.25
KS_YEAR_MAX = 0.30
MIN_FEATURES = 10


def raw_columns_needed(features) -> list:
    """Raw v4-named columns required to compute `features` (raw or derived)."""
    need = []
    for f in features:
        if f in DERIVED:
            num, den = DERIVED[f]
            need += num + den
        elif f in INDICATORS:
            need.append(INDICATORS[f])
        else:
            need.append(f)
    return list(dict.fromkeys(need))


def safe_ratio(num, den):
    """num/den with 0 where den == 0 (or non-finite); float64."""
    num = np.asarray(num, dtype="float64")
    den = np.asarray(den, dtype="float64")
    out = np.zeros(np.broadcast(num, den).shape, dtype="float64")
    ok = np.isfinite(num) & np.isfinite(den) & (den != 0)
    np.divide(num, den, out=out, where=ok)
    return out


def compute_features(raw: dict, features) -> np.ndarray:
    """raw: mapping column name -> 1-D array (v4 names). Returns float32 matrix (rows x len(features))."""
    cols = []
    for f in features:
        if f in DERIVED:
            num, den = DERIVED[f]
            n = sum(np.asarray(raw[c], dtype="float64") for c in num)
            d = sum(np.asarray(raw[c], dtype="float64") for c in den)
            cols.append(safe_ratio(n, d))
        elif f in INDICATORS:
            cols.append((np.asarray(raw[INDICATORS[f]], dtype="float64") == 0).astype("float64"))
        else:
            cols.append(np.asarray(raw[f], dtype="float64"))
    return np.column_stack(cols).astype("float32") if cols else np.empty((0, 0), dtype="float32")


def ks_distance(a, b) -> float:
    """Two-sample Kolmogorov-Smirnov statistic (sup |F_a - F_b|), exact with ties."""
    a = np.sort(np.asarray(a, dtype="float64"))
    b = np.sort(np.asarray(b, dtype="float64"))
    if a.size == 0 or b.size == 0:
        raise ValueError("ks_distance needs two non-empty samples")
    grid = np.concatenate([a, b])
    fa = np.searchsorted(a, grid, side="right") / a.size
    fb = np.searchsorted(b, grid, side="right") / b.size
    return float(np.max(np.abs(fa - fb)))


def select_robust(stats: dict, ks_ext_max=KS_EXTRACTOR_MAX, ks_year_max=KS_YEAR_MAX, min_features=MIN_FEATURES):
    """Pre-declared rule. stats: feature -> {'ks_extractor', 'ks_year', 'degenerate'}.

    1. drop degenerate features (constant in every benign sample);
    2. keep features with ks_extractor <= ks_ext_max AND ks_year <= ks_year_max;
    3. if fewer than `min_features` pass, top up with the non-degenerate features of smallest max(ks_ext, ks_year).
    Returns (selected list in input order, reasons dict).
    """
    reasons, passed = {}, []
    for f, s in stats.items():
        if s.get("degenerate"):
            reasons[f] = "dropped: constant in all benign samples"
            continue
        if s["ks_extractor"] <= ks_ext_max and s["ks_year"] <= ks_year_max:
            passed.append(f)
            reasons[f] = "kept: stable across extractors and years"
        else:
            bad = []
            if s["ks_extractor"] > ks_ext_max:
                bad.append(f"extractor shift KS={s['ks_extractor']:.3f} > {ks_ext_max}")
            if s["ks_year"] > ks_year_max:
                bad.append(f"2017->2018 benign shift KS={s['ks_year']:.3f} > {ks_year_max}")
            reasons[f] = "dropped: " + "; ".join(bad)
    if len(passed) < min_features:
        rest = sorted((f for f in stats if f not in passed and not stats[f].get("degenerate")),
                      key=lambda f: max(stats[f]["ks_extractor"], stats[f]["ks_year"]))
        for f in rest[: min_features - len(passed)]:
            passed.append(f)
            reasons[f] = "kept (top-up to minimum): " + reasons[f].replace("dropped: ", "")
    order = [f for f in stats if f in passed]
    return order, reasons


# ----------------------------------------------------------------------------------------------- normalisation
def signed_log1p(X):
    X = np.asarray(X, dtype="float64")
    return np.sign(X) * np.log1p(np.abs(X))


class RobustNorm:
    """signed log1p, then (x - median) / IQR with statistics from the rows given to fit (benign rows only by design)."""

    def __init__(self, med=None, iqr=None):
        self.med, self.iqr = med, iqr

    def fit(self, X):
        L = signed_log1p(X)
        if L.shape[0] == 0:
            raise ValueError("RobustNorm.fit needs at least one row")
        self.med = np.median(L, axis=0)
        q75, q25 = np.percentile(L, [75, 25], axis=0)
        iqr = q75 - q25
        iqr[iqr <= 1e-9] = 1.0
        self.iqr = iqr
        return self

    def __call__(self, X):
        return ((signed_log1p(X) - self.med) / self.iqr).astype("float32")

    def to_dict(self):
        return {"median": [float(v) for v in self.med], "iqr": [float(v) for v in self.iqr]}


# ----------------------------------------------------------------------------------------------- weights
def balanced_weights(dataset, day, y, label):
    """Sample weights, computed separately for each class (benign, attack), each class totalling half the weight:
    within a class every dataset that has rows of that class gets an equal share, every such day within a dataset an
    equal share of it, and (attack class) every attack label within a day an equal share of that day's.
    Mean weight is 1."""
    dataset = np.asarray(dataset).astype(str)
    day = np.asarray(day).astype(str)
    y = np.asarray(y).astype(int)
    label = np.asarray(label).astype(str)
    w = np.zeros(len(y), dtype="float64")
    classes = [c for c in (0, 1) if (y == c).any()]
    for cls in classes:
        mc = y == cls
        dsets = sorted(set(dataset[mc]))
        for ds in dsets:
            m_ds = mc & (dataset == ds)
            days = sorted(set(day[m_ds]))
            for d in days:
                m_d = m_ds & (day == d)
                share = 1.0 / len(classes) / len(dsets) / len(days)
                labs = sorted(set(label[m_d])) if cls == 1 else [None]
                for l in labs:
                    ml = m_d if l is None else m_d & (label == l)
                    w[ml] = share / len(labs) / ml.sum()
    return (w * len(w) / w.sum()).astype("float64")


def day_equal_weights(day):
    """Weights giving each day equal total weight (used for benign validation FPR)."""
    day = np.asarray(day).astype(str)
    w = np.zeros(len(day), dtype="float64")
    days = sorted(set(day))
    for d in days:
        m = day == d
        w[m] = 1.0 / len(days) / m.sum()
    return w


# ----------------------------------------------------------------------------------------------- thresholds
def weighted_threshold_at_fpr(scores, weights, max_fpr):
    """Smallest threshold t with weighted fraction of benign scores >= t at most max_fpr (alert = score >= t)."""
    s = np.asarray(scores, dtype="float64")
    w = np.asarray(weights, dtype="float64")
    if s.size == 0:
        raise ValueError("need at least one benign score")
    if not 0.0 <= max_fpr < 1.0:
        raise ValueError("max_fpr must be in [0, 1)")
    w = w / w.sum()
    order = np.argsort(-s, kind="mergesort")
    s, w = s[order], w[order]
    # distinct values from the top; fraction at or above each distinct value
    uniq, first = np.unique(-s, return_index=True)  # uniq ascending in -s => descending s
    cum = np.cumsum(w)
    # weight of all rows with score >= value v  = cum at last index of that value
    last = np.r_[first[1:] - 1, len(s) - 1]
    frac_at_or_above = cum[last]
    ok = frac_at_or_above <= max_fpr + 1e-12
    # ok is a prefix (fractions grow); j = last allowed distinct value (-1: none may fire). As in v5's pick_threshold,
    # return the smallest threshold with that alert set: just above the next (first disallowed) distinct value.
    j = int(np.flatnonzero(ok)[-1]) if ok.any() else -1
    return float(np.nextafter(-uniq[j + 1], np.inf))


def fused_thresholds(sup_benign, anom_benign, weights, max_fpr_total=0.05, anom_fpr=0.01):
    """Anomaly threshold at `anom_fpr` weighted benign FPR, then the supervised threshold giving the highest recall
    (lowest threshold) such that the weighted benign FPR of (sup >= t_s) OR (anom >= t_a) stays <= max_fpr_total."""
    sup = np.asarray(sup_benign, dtype="float64")
    w = np.asarray(weights, dtype="float64")
    w = w / w.sum()
    if anom_benign is None:
        return weighted_threshold_at_fpr(sup, w, max_fpr_total), None
    anom = np.asarray(anom_benign, dtype="float64")
    t_a = weighted_threshold_at_fpr(anom, w, anom_fpr)
    fired_a = anom >= t_a
    used = float(w[fired_a].sum())
    rest = ~fired_a
    budget = max_fpr_total - used
    if not rest.any():
        return float(np.inf), t_a
    # budget expressed relative to the weight of the not-yet-fired benign rows
    rel = budget / float(w[rest].sum())
    rel = min(max(rel, 0.0), 1.0 - 1e-12)
    t_s = weighted_threshold_at_fpr(sup[rest], w[rest], rel)
    return t_s, t_a


# ----------------------------------------------------------------------------------------------- statistics
def wilson_interval(k: int, n: int, z: float = 1.96):
    """95% Wilson score interval for a proportion k/n; (None, None) when n == 0."""
    if n <= 0:
        return None, None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return float(max(0.0, centre - half)), float(min(1.0, centre + half))


def adaptation_split(benign_idx, frac, rng):
    """Random calibration subset of the target's BENIGN rows (at least one row). Returns (calib, rest) indices."""
    benign_idx = np.asarray(benign_idx)
    if benign_idx.size == 0:
        raise ValueError("no benign rows to adapt on")
    n = max(1, int(round(frac * benign_idx.size)))
    calib = np.sort(rng.choice(benign_idx, size=n, replace=False))
    rest = np.setdiff1d(benign_idx, calib, assume_unique=False)
    return calib, rest
