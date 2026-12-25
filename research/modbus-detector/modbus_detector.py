"""Research detector for Modbus/TCP networks. Not connected to the live Sentinel-AI system.

ModbusDetector scores CICFlowMeter flows enriched with Modbus content (see experiments/feats.py) and raises an alert when
any of three layers fires:
  allow     a host, host pair, service, function code or register that the site never used in its learning period
  protocol  broken Modbus length, several PDUs in one segment, or more answers than questions, beyond the site's own maximum
  ml        LightGBM score above the site's alarm level
PacketGuard works on raw packets, because the flow exporter drops one-packet flows such as spoofed floods.
Both need an attack-free learning period recorded at the site that is being protected.
"""
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd

from site_baseline import NOV, SiteBaseline

MODEL_DIR = Path(__file__).parent / "model"
MODEL_SHA256 = "5cd695799c45149802d95bf51ddc5d2ed8560b3f06e378b65d3af9f6ad0a6ffe"


class ModbusDetector:
    def __init__(self, model_dir=MODEL_DIR):
        raw = (Path(model_dir) / "modbus_ml.txt").read_bytes()
        if hashlib.sha256(raw).hexdigest() != MODEL_SHA256:
            raise ValueError("modbus_ml.txt does not match the frozen model hash")
        self.model = lgb.Booster(model_str=raw.decode())
        self.config = json.loads((Path(model_dir) / "modbus_ml.json").read_text())
        self.baseline = None

    def learn(self, flows, requests):
        """Learn one site from attack-free flows: the first 70% of the time teaches normal, the rest sets the alarm level."""
        early = (flows["t"] <= flows["t"].quantile(0.7)).to_numpy()
        self.baseline = SiteBaseline().fit(*_subset(flows, requests, early))
        self.set_alarm_levels(self.baseline.transform(*_subset(flows, requests, ~early)))
        return self

    def set_alarm_levels(self, x):
        cfg = self.config
        self.max_bad_length = float(x["raw|mb_badlen"].max()) if len(x) else 0.0
        self.max_pdus = max(1.0, float(x["raw|mb_max_frames"].max())) if len(x) else 1.0
        self.max_extra_answers = max(0.0, float((-x["raw|mb_unanswered"]).max())) if len(x) else 0.0
        self.threshold = cfg["global_threshold"]
        if len(x) >= cfg["min_calibration_flows"]:
            quantile = float(np.quantile(self.model.predict(x[cfg["features"]]), cfg["site_quantile"]))
            self.threshold = max(quantile, cfg["min_site_threshold"])

    def score(self, flows, requests):
        if self.baseline is None:
            raise RuntimeError("call learn() with attack-free traffic of this site first")
        return self.score_features(self.baseline.transform(flows, requests))

    def score_features(self, x):
        out = pd.DataFrame(index=x.index)
        out["allow"] = x[NOV].max(axis=1) > 0
        out["protocol"] = (
            (x["raw|mb_badlen"] > self.max_bad_length)
            | (x["raw|mb_max_frames"] > self.max_pdus)
            | (-x["raw|mb_unanswered"] > self.max_extra_answers)
        )
        out["ml_score"] = self.model.predict(x[self.config["features"]])
        out["ml"] = out["ml_score"] > self.threshold
        out["alert"] = out["allow"] | out["protocol"] | out["ml"]
        out["reason"] = [
            ", ".join(name for name, hit in zip(("allow", "protocol", "ml"), row) if hit)
            for row in out[["allow", "protocol", "ml"]].to_numpy()
        ]
        return out


class PacketGuard:
    """Flags packets from a sender IP, or a sender IP + MAC combination, that the site's learning period never showed."""

    def learn(self, src_ip, src_mac):
        self.known_ips = set(src_ip)
        self.known_bindings = set(zip(src_ip, src_mac))
        return self

    def check(self, src_ip, src_mac):
        new_ip = np.array([ip not in self.known_ips for ip in src_ip], dtype=bool)
        known = np.array([pair in self.known_bindings for pair in zip(src_ip, src_mac)], dtype=bool)
        return pd.DataFrame({"new_ip": new_ip, "changed_mac": ~new_ip & ~known, "alert": new_ip | ~known})


def _subset(flows, requests, mask):
    """Keep the masked flows and renumber the request table, whose column i is a position in flows."""
    position = np.full(len(flows), -1)
    position[mask] = np.arange(mask.sum())
    kept = requests[position[requests["i"].to_numpy()] >= 0].copy()
    kept["i"] = position[kept["i"].to_numpy()]
    return flows[mask].reset_index(drop=True), kept.reset_index(drop=True)
