"""Leak-free Dual Baseline (Per-User + Peer-Group/Role) feature transformer."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd


def _circular_mean_hour(hours: np.ndarray) -> float:
    """Compute circular mean hour in [0, 24)."""
    if len(hours) == 0:
        return 12.0
    angles = 2.0 * math.pi * (np.asarray(hours, dtype=float) / 24.0)
    sin_m = float(np.mean(np.sin(angles)))
    cos_m = float(np.mean(np.cos(angles)))
    ang = math.atan2(sin_m, cos_m)
    if ang < 0.0:
        ang += 2.0 * math.pi
    return float((ang / (2.0 * math.pi)) * 24.0)


def _circular_hour_diff(hours: np.ndarray, ref_hours: np.ndarray) -> np.ndarray:
    """Shortest distance in hours on a 24-hour clock, in [0, 12]."""
    diff = np.abs(hours - ref_hours) % 24.0
    return np.minimum(diff, 24.0 - diff)


class DualBaselineTransformer:
    """Computes per-user and peer-group (role) baseline deviations without target leakage."""

    def __init__(
        self,
        user_col: str = "user_id",
        role_col: str = "role",
        numeric_cols: Optional[List[str]] = None,
        hour_col: Optional[str] = "login_hour",
        min_user_samples: int = 5,
        min_std: float = 0.25,
    ) -> None:
        self.user_col = user_col
        self.role_col = role_col
        self.numeric_cols = list(numeric_cols or [])
        self.hour_col = hour_col
        self.min_user_samples = int(min_user_samples)
        self.min_std = float(min_std)

        self.global_stats: Dict[str, Dict[str, float]] = {}
        self.role_stats: Dict[str, Dict[str, Dict[str, float]]] = {}
        self.user_stats: Dict[str, Dict[str, Dict[str, float]]] = {}
        self.global_mean_hour: float = 12.0
        self.role_mean_hour: Dict[str, float] = {}
        self.user_mean_hour: Dict[str, float] = {}
        self.user_roles: Dict[str, str] = {}
        self.derived_feature_cols: List[str] = []

    def fit(self, df_normal: pd.DataFrame) -> "DualBaselineTransformer":
        """Fit baseline statistics strictly on normal training rows."""
        if df_normal.empty:
            raise ValueError("Cannot fit DualBaselineTransformer on an empty DataFrame.")

        self.global_stats = {}
        self.role_stats = {}
        self.user_stats = {}
        self.role_mean_hour = {}
        self.user_mean_hour = {}
        self.user_roles = {}

        # Global statistics
        for col in self.numeric_cols:
            vals = pd.to_numeric(df_normal[col], errors="coerce").dropna().to_numpy(dtype=float)
            std_val = max(float(np.std(vals, ddof=0)) if len(vals) else 1.0, self.min_std)
            self.global_stats[col] = {
                "count": float(len(vals)),
                "mean": float(np.mean(vals)) if len(vals) else 0.0,
                "std": std_val,
                "p95": float(np.percentile(vals, 95)) if len(vals) else 0.0,
                "p99": float(np.percentile(vals, 99)) if len(vals) else 0.0,
            }

        # Role (peer-group) statistics
        if self.role_col in df_normal.columns:
            for role, grp in df_normal.groupby(self.role_col):
                role_key = str(role)
                self.role_stats[role_key] = {}
                for col in self.numeric_cols:
                    vals = pd.to_numeric(grp[col], errors="coerce").dropna().to_numpy(dtype=float)
                    g_stat = self.global_stats[col]
                    raw_std = float(np.std(vals, ddof=0)) if len(vals) >= 3 else g_stat["std"]
                    self.role_stats[role_key][col] = {
                        "count": float(len(vals)),
                        "mean": float(np.mean(vals)) if len(vals) else g_stat["mean"],
                        "std": max(raw_std, self.min_std),
                        "p95": float(np.percentile(vals, 95)) if len(vals) else g_stat["p95"],
                        "p99": float(np.percentile(vals, 99)) if len(vals) else g_stat["p99"],
                    }
                if self.hour_col and self.hour_col in grp.columns:
                    h_vals = pd.to_numeric(grp[self.hour_col], errors="coerce").dropna().to_numpy(dtype=float)
                    self.role_mean_hour[role_key] = _circular_mean_hour(h_vals)

        # User-level statistics (with peer-group fallback when sparse)
        if self.user_col in df_normal.columns:
            for user, grp in df_normal.groupby(self.user_col):
                user_key = str(user)
                if self.role_col in grp.columns and not grp[self.role_col].dropna().empty:
                    role_key = str(grp[self.role_col].mode().iloc[0])
                else:
                    role_key = "unknown"
                self.user_roles[user_key] = role_key
                self.user_stats[user_key] = {}

                for col in self.numeric_cols:
                    vals = pd.to_numeric(grp[col], errors="coerce").dropna().to_numpy(dtype=float)
                    fallback = self.role_stats.get(role_key, {}).get(col, self.global_stats[col])
                    if len(vals) >= self.min_user_samples:
                        u_mean = float(np.mean(vals))
                        u_std = max(float(np.std(vals, ddof=0)), fallback["std"] * 0.5, self.min_std)
                        u_p95 = float(np.percentile(vals, 95))
                        u_p99 = float(np.percentile(vals, 99))
                    elif len(vals) > 0:
                        # Shrink small-sample user mean toward peer-group mean
                        w = len(vals) / float(self.min_user_samples)
                        u_mean = w * float(np.mean(vals)) + (1.0 - w) * fallback["mean"]
                        u_std = fallback["std"]
                        u_p95 = fallback["p95"]
                        u_p99 = fallback["p99"]
                    else:
                        u_mean = fallback["mean"]
                        u_std = fallback["std"]
                        u_p95 = fallback["p95"]
                        u_p99 = fallback["p99"]

                    self.user_stats[user_key][col] = {
                        "count": float(len(vals)),
                        "mean": u_mean,
                        "std": max(u_std, self.min_std),
                        "p95": u_p95,
                        "p99": u_p99,
                    }

                if self.hour_col and self.hour_col in grp.columns:
                    h_vals = pd.to_numeric(grp[self.hour_col], errors="coerce").dropna().to_numpy(dtype=float)
                    if len(h_vals) >= 3:
                        self.user_mean_hour[user_key] = _circular_mean_hour(h_vals)
                    else:
                        self.user_mean_hour[user_key] = self.role_mean_hour.get(role_key, 12.0)

        if self.hour_col and self.hour_col in df_normal.columns:
            h_all = pd.to_numeric(df_normal[self.hour_col], errors="coerce").dropna().to_numpy(dtype=float)
            self.global_mean_hour = _circular_mean_hour(h_all)

        self.derived_feature_cols = self._build_derived_names()
        return self

    def _build_derived_names(self) -> List[str]:
        names: List[str] = []
        for col in self.numeric_cols:
            names.extend([f"{col}_user_z", f"{col}_role_z", f"{col}_user_ratio"])
        if self.hour_col:
            names.extend(["hour_sin", "hour_cos", "hour_dev_from_user", "hour_dev_from_role"])
        return names

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Append per-user and peer-group deviation features to a copy of df."""
        out = df.copy()
        n = len(out)
        users = (
            out[self.user_col].astype(str).tolist()
            if self.user_col in out.columns
            else ["__unknown__"] * n
        )
        if self.role_col in out.columns:
            roles = [
                str(r) if pd.notna(r) and str(r) != "" else self.user_roles.get(u, "__unknown__")
                for u, r in zip(users, out[self.role_col].tolist())
            ]
        else:
            roles = [self.user_roles.get(u, "__unknown__") for u in users]

        for col in self.numeric_cols:
            vals = pd.to_numeric(out[col], errors="coerce").fillna(self.global_stats[col]["mean"]).to_numpy(dtype=float)
            g_stat = self.global_stats[col]

            u_means = np.empty(n, dtype=float)
            u_stds = np.empty(n, dtype=float)
            r_means = np.empty(n, dtype=float)
            r_stds = np.empty(n, dtype=float)

            for i, (u, r) in enumerate(zip(users, roles)):
                r_stat = self.role_stats.get(r, {}).get(col, g_stat)
                u_stat = self.user_stats.get(u, {}).get(col, r_stat)
                u_means[i] = u_stat["mean"]
                u_stds[i] = u_stat["std"]
                r_means[i] = r_stat["mean"]
                r_stds[i] = r_stat["std"]

            out[f"{col}_user_z"] = np.clip((vals - u_means) / u_stds, -10.0, 20.0)
            out[f"{col}_role_z"] = np.clip((vals - r_means) / r_stds, -10.0, 20.0)
            out[f"{col}_user_ratio"] = np.clip((vals + 0.5) / (np.maximum(u_means, 0.0) + 0.5), 0.0, 20.0)

        if self.hour_col and self.hour_col in out.columns:
            hours = pd.to_numeric(out[self.hour_col], errors="coerce").fillna(self.global_mean_hour).to_numpy(dtype=float)
            angles = 2.0 * math.pi * (hours / 24.0)
            out["hour_sin"] = np.sin(angles)
            out["hour_cos"] = np.cos(angles)

            u_ref_h = np.array(
                [
                    self.user_mean_hour.get(u, self.role_mean_hour.get(r, self.global_mean_hour))
                    for u, r in zip(users, roles)
                ],
                dtype=float,
            )
            r_ref_h = np.array(
                [self.role_mean_hour.get(r, self.global_mean_hour) for r in roles],
                dtype=float,
            )
            out["hour_dev_from_user"] = _circular_hour_diff(hours, u_ref_h)
            out["hour_dev_from_role"] = _circular_hour_diff(hours, r_ref_h)

        return out

    def to_dict(self) -> Dict[str, Any]:
        """Serialize baseline configuration and learned statistics to JSON-friendly dict."""
        return {
            "user_col": self.user_col,
            "role_col": self.role_col,
            "numeric_cols": self.numeric_cols,
            "hour_col": self.hour_col,
            "min_user_samples": self.min_user_samples,
            "min_std": self.min_std,
            "global_mean_hour": self.global_mean_hour,
            "global_stats": self.global_stats,
            "role_mean_hour": self.role_mean_hour,
            "role_stats": self.role_stats,
            "user_count": len(self.user_stats),
            "user_roles": self.user_roles,
            "user_mean_hour": self.user_mean_hour,
            "user_stats": self.user_stats,
        }

    def save_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
