"""Shared evaluation metrics and matplotlib reporting helpers for Phase 4."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray = None,
) -> Dict[str, Any]:
    """Compute binary classification and operational FPR metrics."""
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    out: Dict[str, Any] = {
        "support_normal": int(tn + fp),
        "support_malicious": int(tp + fn),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }
    if y_score is not None and len(np.unique(y_true)) > 1:
        y_score = np.asarray(y_score, dtype=float)
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, y_score)), 4)
    else:
        out["roc_auc"] = None
        out["pr_auc"] = None
    return out


def plot_confusion_matrix(
    tn: int, fp: int, fn: int, tp: int, title: str, out_path: Path
) -> None:
    """Save a clear 2x2 confusion matrix PNG."""
    cm = np.array([[tn, fp], [fn, tp]], dtype=int)
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    classes = ["Normal (0)", "Insider Threat (1)"]
    ax.set(
        xticks=[0, 1],
        yticks=[0, 1],
        xticklabels=classes,
        yticklabels=classes,
        ylabel="Actual Label",
        xlabel="Predicted Label",
        title=title,
    )
    thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                f"{cm[i, j]:,}",
                ha="center",
                va="center",
                color="white" if cm[i, j] > thresh else "black",
                fontsize=12,
                fontweight="bold",
            )
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_pr_roc_curves(
    y_true: np.ndarray,
    curves: Dict[str, Tuple[np.ndarray, str]],
    title_prefix: str,
    out_path: Path,
) -> None:
    """Save side-by-side ROC and Precision-Recall curves."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    y_true = np.asarray(y_true, dtype=int)

    for label, (scores, color) in curves.items():
        scores = np.asarray(scores, dtype=float)
        fpr_arr, tpr_arr, _ = roc_curve(y_true, scores)
        roc_v = roc_auc_score(y_true, scores)
        ax1.plot(fpr_arr, tpr_arr, label=f"{label} (AUC={roc_v:.3f})", color=color, lw=2)

        prec_arr, rec_arr, _ = precision_recall_curve(y_true, scores)
        pr_v = average_precision_score(y_true, scores)
        ax2.plot(rec_arr, prec_arr, label=f"{label} (AP={pr_v:.3f})", color=color, lw=2)

    ax1.plot([0, 1], [0, 1], "k--", alpha=0.4)
    ax1.set_title(f"{title_prefix} — ROC Curve")
    ax1.set_xlabel("False Positive Rate")
    ax1.set_ylabel("True Positive Rate (Recall)")
    ax1.legend(loc="lower right", fontsize=8.5)
    ax1.grid(alpha=0.25)

    ax2.set_title(f"{title_prefix} — Precision-Recall Curve")
    ax2.set_xlabel("Recall")
    ax2.set_ylabel("Precision")
    ax2.legend(loc="best", fontsize=8.5)
    ax2.grid(alpha=0.25)

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_risk_distribution(
    y_true: np.ndarray,
    risk_scores: np.ndarray,
    threshold: float,
    title: str,
    out_path: Path,
) -> None:
    """Save histogram comparing Normal vs Insider Threat 0-100 risk scores."""
    y_true = np.asarray(y_true, dtype=int)
    risk_scores = np.asarray(risk_scores, dtype=float)
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    bins = np.linspace(0, 100, 26)
    ax.hist(
        risk_scores[y_true == 0],
        bins=bins,
        alpha=0.65,
        density=True,
        label="Normal",
        color="#2563eb",
    )
    ax.hist(
        risk_scores[y_true == 1],
        bins=bins,
        alpha=0.65,
        density=True,
        label="Insider Threat",
        color="#dc2626",
    )
    ax.axvline(threshold, color="black", linestyle="--", lw=1.8, label=f"Alert Threshold ({threshold:.1f})")
    ax.set_title(title)
    ax.set_xlabel("Hybrid Risk Score (0-100)")
    ax.set_ylabel("Normalized Density")
    ax.legend()
    ax.grid(alpha=0.25)
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
