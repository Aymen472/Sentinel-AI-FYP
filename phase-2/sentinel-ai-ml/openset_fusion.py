"""Open-set fusion logic for the Phase 2 anomaly layer (research only; numpy-only, no I/O).

Decision rule (fixed before any held-out result was seen):
    alert = supervised_score >= supervised_threshold  OR  anomaly_score >= anomaly_threshold
Each alert is routed so an analyst can tell the two paths apart:
    ROUTE_NONE           - no alert
    ROUTE_KNOWN          - supervised model fired (with or without the anomaly path): "known attack pattern"
    ROUTE_UNKNOWN        - only the anomaly path fired: "unknown suspicious" (open-set alert)
Higher scores always mean "more suspicious" for both inputs.
"""
from __future__ import annotations

import numpy as np

ROUTE_NONE = 0
ROUTE_KNOWN = 1
ROUTE_UNKNOWN = 2
ROUTE_NAMES = {ROUTE_NONE: "none", ROUTE_KNOWN: "known_attack", ROUTE_UNKNOWN: "unknown_suspicious"}

# Coarse attack families used for the per-family tables (labels of the corrected CICIDS2017 + CICDDoS2019 Portmap
# + CSE-CIC-IDS2018 files). Anything unmapped keeps its own label.
FAMILY_GROUPS = {
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS Slowloris": "DoS", "DoS Slowhttptest": "DoS",
    "DoS attacks-Hulk": "DoS", "DoS attacks-GoldenEye": "DoS", "DoS attacks-Slowloris": "DoS",
    "DoS attacks-SlowHTTPTest": "DoS",
    "Heartbleed": "Heartbleed",
    "FTP-Patator": "Patator", "SSH-Patator": "Patator", "FTP-BruteForce": "Patator", "SSH-Bruteforce": "Patator",
    "Web Attack - Brute Force": "Web", "Web Attack - XSS": "Web", "Web Attack - SQL Injection": "Web",
    "Brute Force -Web": "Web", "Brute Force -XSS": "Web", "SQL Injection": "Web",
    "Infiltration": "Infiltration", "Infiltration - Portscan": "Infiltration", "Infilteration": "Infiltration",
    "Botnet": "Bot", "Bot": "Bot",
    "DDoS": "DDoS", "DDoS attacks-LOIC-HTTP": "DDoS", "DDOS attack-LOIC-UDP": "DDoS", "DDOS attack-HOIC": "DDoS",
    "Portscan": "PortScan", "PortScan": "PortScan",
    "Portmap": "DDoS-reflection (Portmap)",
}


def family_group(label: str) -> str:
    return FAMILY_GROUPS.get(str(label).strip(), str(label).strip())


def threshold_at_fpr(benign_scores, max_fpr: float) -> float:
    """Smallest threshold t such that the fraction of benign validation scores >= t is <= max_fpr.

    Same rule as the v5 study's pick_threshold, applied to benign-only validation scores.
    """
    neg = np.sort(np.asarray(benign_scores, dtype="float64"))
    if neg.size == 0:
        raise ValueError("threshold_at_fpr needs at least one benign validation score")
    if not 0.0 <= max_fpr < 1.0:
        raise ValueError("max_fpr must be in [0, 1)")
    k = int(np.floor(max_fpr * neg.size))  # benign rows allowed above threshold
    return float(np.nextafter(neg[neg.size - k - 1], np.inf))


def route(sup_score, sup_thr, anom_score, anom_thr):
    """Per-row route code (see module docstring). Either score may be None to disable that path."""
    if sup_score is None and anom_score is None:
        raise ValueError("at least one path is required")
    n = len(sup_score) if sup_score is not None else len(anom_score)
    sup = np.asarray(sup_score) >= sup_thr if sup_score is not None else np.zeros(n, dtype=bool)
    anom = np.asarray(anom_score) >= anom_thr if anom_score is not None else np.zeros(n, dtype=bool)
    if sup.shape != anom.shape:
        raise ValueError("score arrays must have the same length")
    out = np.full(n, ROUTE_NONE, dtype=np.int8)
    out[anom] = ROUTE_UNKNOWN
    out[sup] = ROUTE_KNOWN  # supervised wins when both fire
    return out


def precision_at_prevalence(recall, fpr, prevalence: float = 0.01):
    """Precision expected when attacks are `prevalence` of traffic (base-rate view; Bayes)."""
    if recall is None or fpr is None:
        return None
    num = prevalence * recall
    den = num + (1.0 - prevalence) * fpr
    return float(num / den) if den > 0 else None


def confusion_metrics(y, alert, prevalence: float = 0.01) -> dict:
    y = np.asarray(y).astype(bool)
    alert = np.asarray(alert).astype(bool)
    tp = int((alert & y).sum()); fp = int((alert & ~y).sum())
    fn = int((~alert & y).sum()); tn = int((~alert & ~y).sum())
    rec = tp / (tp + fn) if (tp + fn) else None
    prec = tp / (tp + fp) if (tp + fp) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    if rec is None:
        f1 = None
    elif prec is None or (prec + rec) == 0:
        f1 = 0.0
    else:
        f1 = 2 * prec * rec / (prec + rec)
    return {"rows": int(y.size), "attack_rows": int(y.sum()), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": rec, "precision": prec, "f1": f1, "fpr": fpr,
            f"precision_at_{prevalence:g}_prevalence": precision_at_prevalence(rec, fpr, prevalence)}


def fused_metrics(y, routes, labels=None, unseen_labels=(), prevalence: float = 0.01) -> dict:
    """Metrics for a routed decision: overall, unseen-family recall, and how many hits came only via anomaly."""
    y = np.asarray(y).astype(bool)
    routes = np.asarray(routes)
    alert = routes != ROUTE_NONE
    out = confusion_metrics(y, alert, prevalence)
    out["alerts_known_route"] = int((routes == ROUTE_KNOWN).sum())
    out["alerts_unknown_route"] = int((routes == ROUTE_UNKNOWN).sum())
    out["tp_anomaly_only"] = int(((routes == ROUTE_UNKNOWN) & y).sum())
    out["fp_anomaly_only"] = int(((routes == ROUTE_UNKNOWN) & ~y).sum())
    out["share_of_tp_from_anomaly_only"] = (out["tp_anomaly_only"] / out["tp"]) if out["tp"] else None
    if labels is not None:
        labels = np.asarray(labels)
        unseen = np.isin(labels, list(unseen_labels)) & y
        out["unseen_attack_rows"] = int(unseen.sum())
        out["unseen_recall"] = float(alert[unseen].mean()) if unseen.any() else None
    return out


def per_label_recall(labels, y, alert, group: bool = False) -> dict:
    labels = np.asarray(labels)
    y = np.asarray(y).astype(bool)
    alert = np.asarray(alert).astype(bool)
    keys = np.array([family_group(l) for l in labels]) if group else labels
    res = {}
    for k in sorted(set(keys[y])):
        m = (keys == k) & y
        res[str(k)] = {"rows": int(m.sum()), "recall": float(alert[m].mean())}
    return res
