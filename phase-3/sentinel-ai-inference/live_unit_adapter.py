"""Exporter-parity adapter for Phase 3 live flows (OPT-IN, default OFF).

What it does
  Maps a flow record from a non-training exporter onto the v4 CICIDS feature contract using a
  parity-derived configuration (parity/adapter_config_*.json) produced by parity/exporter_parity.py:
    1. optional seconds -> microseconds for the 23 time-based features (exporters that emit seconds),
    2. a per-feature multiplicative correction learned on a calibration half of PAIRED flows,
    3. only features that PASSED the held-out parity threshold are marked trusted; every other
       feature is passed through unchanged and listed in `untrusted_features`, so a caller can see
       exactly how much of the vector is still off-contract.

What it does NOT do
  It never touches the frozen v4 models, never changes thresholds, and is not wired into the
  receiver. It is enabled only when SENTINEL_LIVE_UNIT_ADAPTER=1 (and a config file is given).
  With the parity evidence available on this host it does NOT make live Wi-Fi flows
  contract-equivalent; see parity/REPORT.md.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from flow_feature_map import TIME_UNIT_FEATURES

ENV_FLAG = "SENTINEL_LIVE_UNIT_ADAPTER"
DEFAULT_CONFIG = Path(__file__).resolve().parent / "parity" / "adapter_config_live.json"


def adapter_enabled() -> bool:
    return os.environ.get(ENV_FLAG, "0").strip().lower() in {"1", "true", "yes"}


class LiveUnitAdapter:
    def __init__(self, config: Dict[str, Any]):
        self.source_time_unit = str(config.get("source_time_unit", "us")).lower()
        self.scales: Dict[str, float] = {k: float(v) for k, v in (config.get("scales") or {}).items()}
        self.accepted: List[str] = list(config.get("accepted_features") or [])
        self.config_id = config.get("config_id", "unknown")

    @classmethod
    def from_file(cls, path: Optional[Path] = None) -> "LiveUnitAdapter":
        p = Path(path or DEFAULT_CONFIG)
        return cls(json.loads(p.read_text(encoding="utf-8")))

    def transform(self, features: Dict[str, float], feature_order: Iterable[str]) -> Tuple[Dict[str, float], Dict[str, Any]]:
        order = list(feature_order)
        out: Dict[str, float] = {}
        unit_scaled = 0
        for name in order:
            v = float(features.get(name, 0.0))
            if self.source_time_unit in {"s", "sec", "seconds"} and name in TIME_UNIT_FEATURES:
                v *= 1_000_000.0
                unit_scaled += 1
            if name in self.accepted and name in self.scales:
                v *= self.scales[name]
            out[name] = v
        trusted = [n for n in order if n in self.accepted]
        meta = {
            "adapter": "live_unit_adapter", "config_id": self.config_id,
            "unit_scaled_feature_count": unit_scaled,
            "trusted_feature_count": len(trusted),
            "untrusted_features": [n for n in order if n not in self.accepted],
            "contract_equivalent": len(trusted) == len(order),
        }
        return out, meta


def maybe_adapt(features: Dict[str, float], feature_order: Iterable[str], config_path: Optional[Path] = None):
    """No-op unless the flag is set AND a config exists; returns (features, meta_or_None)."""
    if not adapter_enabled():
        return features, None
    p = Path(config_path or DEFAULT_CONFIG)
    if not p.exists():
        return features, {"adapter": "live_unit_adapter", "error": f"config not found: {p.name}", "applied": False}
    return LiveUnitAdapter.from_file(p).transform(features, feature_order)
