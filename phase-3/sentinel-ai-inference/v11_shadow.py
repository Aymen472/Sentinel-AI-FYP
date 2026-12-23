"""v11 SHADOW score for Phase 3 (read-only use of the v11-live bundle; frozen v4 stays the alert decision).

v11 = mean of two Hybrids (RF 0.5 + XGB 0.25 + DNN 0.25) that see the 72 CICIDS flow features plus connection
context computed from the flow stream itself:
  A: 6 v7 context counts over the last 100 flows of the stream (same src, same dst, same src+dst port,
     same dst+src port, same src+dst pair, src dst-port ratio)
  B: ctx_dst, ctx_dst_sport + 5 destination-side features over that destination's own last 100 flows
     (flows, distinct dst ports, distinct sources, share on this dst port, log1p of seconds covered)
StreamContext reproduces generalisation_v7.context_features and generalisation_v9.dst_context exactly when flows
arrive in timestamp order (tests/test_v11_shadow.py checks this against the training code). Live flows arrive in
export order (CICFlowMeter writes a flow when it ends), so live context is an approximation of the training one.

Flows without source and destination IP (e.g. CICIDS-contract replay rows that carry no addresses) get
v11 status "no_context" and no v11 verdict, because the context features would be meaningless.

Default bundle = v11j all-days at the java5 threshold (java_calibration.json, set on Monday Java flows).
v11n (trained on Java CICFlowMeter flows, runs/cicids_v11n_live) was the default for a few hours on 23 Dec 2026: on the
honest Friday test it gave FPR 1.84%, DDoS 100%, Botnet 8.8%, but on the real lab Wi-Fi capture of 21 Dec it flagged
85.3% of the benign baseline flows (v11j java5: 4.0%), so it was taken back out of the live path. Use it with
SENTINEL_V11_BUNDLE=<...>/cicids_v11n_live/bundle_monthu. The live Python Wi-Fi exporter was not measured.
Since 2026-12-23 (user decision) this v11j score DECIDES live network alerts in app.py (SENTINEL_NETWORK_DECIDER=v11j;
frozen v4 = second opinion; rollback SENTINEL_NETWORK_DECIDER=v4). Lab Wi-Fi benign alert rate: v4 88.2%, v11j 4.0%.
"""
from __future__ import annotations

import json
import math
import os
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from fast_scoring import forest_attack_probability

CONTEXT_WINDOW = 100
DST_WINDOW = 100
MAX_DESTINATIONS = 50_000  # per-destination windows kept (least recently seen dropped first)


def _ts_seconds(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and math.isfinite(float(value)):
        v = float(value)
        return v / 1000.0 if v > 1e11 else v  # epoch ms or s
    s = str(value).strip()
    try:
        import pandas as pd
        if "/" in s:  # Java CICFlowMeter writes day first: 07/12/2026 01:02:03 PM = 7 December
            t = pd.to_datetime(s, format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
        else:
            t = pd.to_datetime(s, format="ISO8601", errors="coerce")
        if t is pd.NaT or t is None or (isinstance(t, float) and math.isnan(t)):
            t = pd.to_datetime(s, errors="coerce")
        if t is pd.NaT or t is None:
            return None
        if t.tzinfo is None:  # training timestamps are naive; same convention here
            return t.value / 1e9
        return t.tz_convert("UTC").tz_localize(None).value / 1e9
    except Exception:
        return None


class StreamContext:
    """Incremental v7 + v9 context features, one flow at a time (not thread-safe: call under a lock)."""

    def __init__(self, window: int = CONTEXT_WINDOW, dst_window: int = DST_WINDOW,
                 max_destinations: int = MAX_DESTINATIONS) -> None:
        self.window, self.dst_window, self.max_dst = window, dst_window, max_destinations
        self.recent: deque = deque()
        self.counts = {k: Counter() for k in ("src", "dst", "src_dport", "dst_sport", "src_dst")}
        self.per_dst: "OrderedDict[str, deque]" = OrderedDict()

    @staticmethod
    def _keys(src, dst, sport, dport):
        return {"src": src, "dst": dst, "src_dport": (src, dport), "dst_sport": (dst, sport), "src_dst": (src, dst)}

    def update(self, src: str, dst: str, sport: float, dport: float, ts: Optional[float]) -> List[float]:
        """Context of this flow (v7 counts over the PREVIOUS window flows, v9 over this dst's window incl. this flow),
        then add the flow to the stream. Returns 11 values: 6 v7 context + 5 dst context."""
        keys = self._keys(src, dst, sport, dport)
        c = {k: float(self.counts[k][v]) for k, v in keys.items()}
        v7 = [c["src"], c["dst"], c["src_dport"], c["dst_sport"], c["src_dst"], (c["src_dport"] + 1) / (c["src"] + 1)]
        self.recent.append(keys)
        for k, v in keys.items():
            self.counts[k][v] += 1
        if len(self.recent) > self.window:
            old = self.recent.popleft()
            for k, v in old.items():
                self.counts[k][v] -= 1
                if self.counts[k][v] <= 0:
                    del self.counts[k][v]

        win = self.per_dst.get(dst)
        if win is None:
            win = deque(maxlen=self.dst_window)
            self.per_dst[dst] = win
            if len(self.per_dst) > self.max_dst:
                self.per_dst.popitem(last=False)
        else:
            self.per_dst.move_to_end(dst)
        win.append((src, dport, ts))
        n = len(win)
        dports = len({d for _, d, _ in win})
        srcs = len({s for s, _, _ in win})
        same = sum(1 for _, d, _ in win if d == dport) / n
        t0 = win[0][2]
        span = (ts - t0) if (ts is not None and t0 is not None) else 0.0
        return v7 + [float(n), float(dports), float(srcs), float(same), math.log1p(max(span, 0.0))]


def adapt_exporter(r: Dict[str, float]) -> Dict[str, float]:
    """Recompute the columns the Java CICFlowMeter (98a5eba) defines differently from the corrected CICIDS2017 CSV
    that v11 was trained on. In that CSV these identities hold on 100% of checked rows, so applying them to every flow
    is safe: Subflow Fwd/Bwd Bytes = direction bytes / all packets; Down/Up Ratio = bwd packets / fwd packets."""
    out = dict(r)
    fwd, bwd = float(r.get("Total Fwd Packets", 0.0)), float(r.get("Total Backward Packets", 0.0))
    tot = fwd + bwd
    out["Subflow Fwd Bytes"] = float(r.get("Total Length of Fwd Packets", 0.0)) / tot if tot > 0 else 0.0
    out["Subflow Bwd Bytes"] = float(r.get("Total Length of Bwd Packets", 0.0)) / tot if tot > 0 else 0.0
    out["Down/Up Ratio"] = bwd / fwd if fwd > 0 else 0.0
    return out


def _signed_log1p(x: np.ndarray) -> np.ndarray:
    return np.sign(x) * np.log1p(np.abs(x))


class _Part:
    def __init__(self, folder: Path, spec: Dict[str, Any], weights: Dict[str, float]) -> None:
        import joblib
        import tensorflow as tf
        self.features = list(spec["features"])
        self.med = np.asarray(spec["norm_median"], dtype="float64")
        self.iqr = np.asarray(spec["norm_iqr"], dtype="float64")
        self.rf = joblib.load(folder / spec["rf"])
        self.xgb = joblib.load(folder / spec["xgb"])
        self.dnn = tf.keras.models.load_model(folder / spec["dnn"], compile=False)
        for est in (self.rf, self.xgb):  # single-thread scoring of small live batches
            try:
                est.set_params(n_jobs=1)
            except Exception:
                pass
        self.w = weights

    def score(self, X: np.ndarray) -> np.ndarray:
        Z = np.clip((_signed_log1p(X.astype("float64")) - self.med) / self.iqr, -100, 100).astype("float32")
        # small live batches: skip the sklearn thread-pool overhead (same value, see fast_scoring.py)
        rf = forest_attack_probability(self.rf, Z) if len(Z) <= 4096 else self.rf.predict_proba(Z)[:, 1]
        xgb = self.xgb.predict_proba(Z)[:, 1]
        dnn = (self.dnn(Z, training=False).numpy()[:, 0] if len(Z) <= 4096
               else self.dnn.predict(Z, batch_size=8192, verbose=0)[:, 0]).astype("float64")
        return self.w["random_forest"] * rf + self.w["xgboost"] * xgb + self.w["dnn"] * dnn


def default_bundle_dir(phase2_dir: Path) -> Path:
    return Path(os.environ.get("SENTINEL_V11_BUNDLE", phase2_dir / "runs" / "cicids_v11j_live" / "bundle_all"))


def choose_threshold(bundle_dir: Path, cfg: Dict[str, Any], operating_point: Optional[str] = None):
    """(operating point, threshold, calibration note). Optional java_calibration.json next to the bundle adds thresholds
    measured on benign Java CICFlowMeter flows and its default wins over the CSV one. Order: argument,
    SENTINEL_V11_OP, calibration default, bundle default. An unreadable calibration file is ignored."""
    thresholds, default, note = dict(cfg["thresholds"]), cfg.get("default_operating_point", "op1"), None
    f = Path(bundle_dir) / "java_calibration.json"
    if f.exists():
        try:
            cal = json.loads(f.read_text(encoding="utf-8"))
            extra = {k: float(v) for k, v in cal["thresholds"].items()}
            if cal["default_operating_point"] not in extra:
                raise KeyError("default_operating_point")
            thresholds.update(extra)
            default, note = cal["default_operating_point"], cal.get("source")
        except (ValueError, KeyError, TypeError, AttributeError):
            note = "java_calibration.json unreadable, CSV thresholds used"
    op = operating_point or os.environ.get("SENTINEL_V11_OP", default)
    return op, float(thresholds[op]), note


class V11Shadow:
    """Loads a v11-live bundle and scores flows (features dict in v4 column names + flow metadata)."""

    def __init__(self, bundle_dir: Path, operating_point: Optional[str] = None) -> None:
        self.dir = Path(bundle_dir)
        self.cfg = json.loads((self.dir / "v11_config.json").read_text(encoding="utf-8"))
        self.op, self.threshold, self.calibration = choose_threshold(self.dir, self.cfg, operating_point)
        self.parts = {k: _Part(self.dir, spec, self.cfg["weights"]) for k, spec in self.cfg["models"].items()}
        a = self.parts["A"].features
        self.flow_features = a[:72]
        self.context = StreamContext(self.cfg.get("context_window_flows", CONTEXT_WINDOW),
                                     self.cfg.get("dst_window_flows", DST_WINDOW))
        self.ctx_names = a[72:78] + [f for f in self.parts["B"].features[72:] if f.startswith("dctx_")]
        self.zeroed = [self.flow_features.index(c) for c in self.cfg.get("zeroed_features", [])]
        # v11n bundles are trained on Java CICFlowMeter flows themselves: no exporter adapter for them.
        self.native = self.cfg.get("source") == "cicids2017_java"
        self.flows_scored = 0
        self.flows_without_context = 0

    def info(self) -> Dict[str, Any]:
        return {"loaded": True, "bundle": self.cfg.get("bundle"), "operating_point": self.op,
                "threshold": self.threshold, "calibration": self.calibration, "recipe": self.cfg.get("recipe"),
                "zeroed_features": self.cfg.get("zeroed_features", []),
                "source": self.cfg.get("source", "cicids2017_improved"), "exporter_adapter": "none (exporter-native training)" if self.native else "subflow_downup", "flows_scored": self.flows_scored, "flows_without_context": self.flows_without_context}

    def adapt(self, r: Dict[str, float]) -> Dict[str, float]:
        return dict(r) if self.native else adapt_exporter(r)

    def matrix(self, rows: Sequence[Dict[str, float]], ctx: np.ndarray) -> np.ndarray:
        flow = np.array([[float(a.get(c, 0.0)) for c in self.flow_features] for a in map(self.adapt, rows)],
                        dtype="float64")
        return np.hstack([flow, ctx])

    def score_matrix(self, M: np.ndarray) -> Dict[str, np.ndarray]:
        """M: 72 flow + 6 v7 ctx + 5 dst ctx columns (training order of the v9 'c' vector), exporter adapter
        already applied. Columns listed as zeroed_features in the bundle are set to 0 here, as in training."""
        if self.zeroed:
            M = M.copy()
            M[:, self.zeroed] = 0.0
        a_cols = list(range(78))
        b_cols = list(range(72)) + [73, 75] + list(range(78, 83))
        sa = self.parts["A"].score(M[:, a_cols])
        sb = self.parts["B"].score(M[:, b_cols])
        return {"A": sa, "B": sb, "score": (sa + sb) / 2}

    def score_flows(self, rows: Sequence[Dict[str, float]], metas: Sequence[Optional[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """Updates the stream context in the given order, then scores. Not thread-safe (caller holds a lock)."""
        out: List[Optional[Dict[str, Any]]] = [None] * len(rows)
        ok_idx, ctx_rows = [], []
        for i, (r, m) in enumerate(zip(rows, metas)):
            m = m or {}
            src, dst = m.get("src_ip"), m.get("dst_ip")
            if not src or not dst or src == "0.0.0.0" or dst == "0.0.0.0":
                self.flows_without_context += 1
                out[i] = {"status": "no_context", "note": "no source/destination IP: v11 context cannot be computed"}
                continue
            ts = _ts_seconds(m.get("timestamp"))
            ctx_rows.append(self.context.update(str(src), str(dst), float(r.get("Source Port", 0.0)),
                                                float(r.get("Destination Port", 0.0)), ts))
            ok_idx.append(i)
        if ok_idx:
            M = self.matrix([rows[i] for i in ok_idx], np.asarray(ctx_rows, dtype="float64"))
            s = self.score_matrix(M)
            for j, i in enumerate(ok_idx):
                sc = float(s["score"][j])
                out[i] = {"status": "scored", "score": round(sc, 6), "alert": bool(sc >= self.threshold),
                          "threshold": self.threshold, "operating_point": self.op,
                          "score_a": round(float(s["A"][j]), 6), "score_b": round(float(s["B"][j]), 6),
                          "context": {k: round(float(v), 4) for k, v in zip(self.ctx_names, M[j, 72:])}}
            self.flows_scored += len(ok_idx)
        return out  # type: ignore[return-value]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
