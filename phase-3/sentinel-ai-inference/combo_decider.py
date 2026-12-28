"""Live network decider "v11m_combo" (owner decision 26 Dec 2026, after zero-day rounds R2b/R3).

combo alert = v11m flow alert OR beacon v2 alert (base) OR host escalation:
  - v11m: runs/cicids_v11m_live/bundle_monthu_multi (v11u recipe + CICIDS Mon-Thu + owner train halves + CSE-2018
    benign hosts), scored with its own stream context (same code as v11_shadow.py).
  - beacon v2: runs/beacon_v2 (HistGradientBoosting on per-channel 5/30/120-min repeated-contact features).
  - escalation (rule E2 of R3, host_escalation.py): a source host with >= 20 base alerts in 30 min that are >= 30%
    of its flows in those 30 min is escalated for 2 h (extended by each new base alert); while escalated, its flows
    above the LOW thresholds are alerts too ("escalated").
Thresholds = per-site calibration for the owner's network, from combo_site_calibration.json (built by
parity/build_combo_calibration.py from the owner's TRAIN-half benign flows of 21 Dec lab and 23 Dec home):
own budgets v11m 1%, beacon v2 1%; low thresholds at 20%.

Live state (all in memory, bounded, lost on restart: escalation and beacon windows start empty after a restart):
  - beacon state per source host (BeaconHostState): per window size the current fixed time bin's channels, at most
    MAX_FLOWS_PER_HOST flows per channel, at most MAX_HOSTS hosts (least recently seen dropped).
  - escalation per source host: base-alert and flow times of the last 30 min and the escalation end time.
Live vs offline: offline beacon v2 features use whole fixed time bins (they include later flows of the same bin);
live features use the part of the bin seen so far. Escalation is causal in both.
"""
from __future__ import annotations

import json
import math
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

import beacon_v2 as B2
import r7_shadow
from v11_shadow import V11Shadow, _ts_seconds

HERE = Path(__file__).resolve().parent
CALIBRATION = HERE / "combo_site_calibration.json"
MAX_HOSTS = 2000
MAX_FLOWS_PER_HOST = 3000
ESC_K, ESC_FRAC, ESC_WINDOW_S, ESC_HOLD_S = 20, 0.3, 1800, 7200
MAX_ESC_FLOWS = 20000


class _HostEscalation:
    __slots__ = ("alerts", "flows", "until", "since")

    def __init__(self) -> None:
        self.alerts: deque = deque()
        self.flows: deque = deque(maxlen=MAX_ESC_FLOWS)
        self.until = -math.inf
        self.since: Optional[float] = None


def _q(x: np.ndarray, q: float) -> float:
    return float(np.quantile(x, q)) if len(x) else math.nan


class BeaconHostState:
    """Incremental beacon v2 features for one source host (same definitions as beacon_v2._window_features, over the
    part of each fixed time bin seen so far). Per window size: the current bin index, per-destination channel lists
    (at most MAX_FLOWS_PER_HOST flows each) and the host's flow count in the bin."""

    __slots__ = ("w",)

    def __init__(self) -> None:
        self.w = {w: {"win": None, "chan": {}, "n": 0} for w in B2.WINDOWS_S}

    def add(self, dst: str, dport: int, t: float, nbytes: float, pkts: float, dur: float) -> Dict[str, float]:
        out: Dict[str, float] = {}
        for w, st in self.w.items():
            win = math.floor(t / w)
            if st["win"] is None or win > st["win"]:  # a new bin starts: the old bin's flows no longer count
                st["win"], st["chan"], st["n"] = win, {}, 0
            ch = st["chan"].get(dst)
            if ch is None:
                ch = {k: deque(maxlen=MAX_FLOWS_PER_HOST) for k in ("t", "b", "p", "d", "port")}
                st["chan"][dst] = ch
            for k, v in (("t", t), ("b", nbytes), ("p", pkts), ("d", dur), ("port", dport)):
                ch[k].append(v)
            st["n"] += 1
            tt = np.sort(np.fromiter(ch["t"], float))
            gaps = np.diff(tt)
            b = np.fromiter(ch["b"], float)
            n = len(tt)
            gm, g90 = (float(np.median(gaps)), _q(gaps, 0.9)) if len(gaps) else (math.nan, math.nan)
            bm, b90 = float(np.median(b)), _q(b, 0.9)
            f = {"n": n, "ports": len(set(ch["port"])), "gap_med": gm,
                 "gap_le1": float(np.mean(gaps <= 1)) if len(gaps) else math.nan,
                 "b_med": bm, "b_zero": float(np.mean(b == 0)), "p_med": float(np.median(np.fromiter(ch["p"], float))),
                 "dur_med": float(np.median(np.fromiter(ch["d"], float))), "h_dsts": len(st["chan"]),
                 "share": n / st["n"], "rate": n / (w / 60.0), "b_spread": (b90 - bm) / (bm + 1),
                 "gap_spread": (g90 - gm) / (gm + 1) if len(gaps) else math.nan}
            if w == max(B2.WINDOWS_S):
                f["persist"] = len(set(np.floor(tt / B2.BIN_S).astype("int64").tolist())) / (w / B2.BIN_S)
            for k, v in f.items():
                out[f"w{w // 60}_{k}"] = math.log1p(max(v, 0.0)) if not (isinstance(v, float) and math.isnan(v)) else math.nan
        return out


class ComboDecider:
    def __init__(self, phase2_dir: Path, calibration: Path = CALIBRATION, r7_shadow_on: bool = False) -> None:
        cal = json.loads(Path(calibration).read_text(encoding="utf-8"))
        self.cal = cal
        self.v11m = V11Shadow(phase2_dir / cal["v11m_bundle"])
        self.thr = {k: float(v) for k, v in cal["thresholds"].items()}  # v11m, v11m_low, beacon2, beacon2_low
        import joblib
        b2dir = phase2_dir / cal["beacon_v2_run"]
        self.b2 = joblib.load(b2dir / "beacon_v2_hgb.pkl")
        self.b2_features = json.loads((b2dir / "beacon_v2_config.json").read_text(encoding="utf-8"))["features"]
        self.buf: "OrderedDict[str, BeaconHostState]" = OrderedDict()
        self.esc: "OrderedDict[str, _HostEscalation]" = OrderedDict()
        self.counts = {"scored": 0, "base_alerts": 0, "escalated_alerts": 0, "hosts_escalated": 0}
        # R7 self-baseline as SHADOW (29 Dec 2026): logs what it would add, never changes `alert`.
        # Off: SENTINEL_R7_SHADOW=0 and restart.
        self.r7 = None
        self.r7_error: Optional[str] = None
        if r7_shadow_on and r7_shadow.enabled():  # only the live API (app.py) turns it on
            try:
                self.r7 = r7_shadow.R7Shadow()
            except Exception as exc:  # the shadow must never stop the live decider
                self.r7_error = str(exc)[:300]

    def info(self) -> Dict[str, Any]:
        return {"loaded": True, "v11m_bundle": self.cal["v11m_bundle"], "beacon_v2_run": self.cal["beacon_v2_run"],
                "thresholds": self.thr, "calibration": self.cal.get("source"),
                "escalation": {"k": ESC_K, "share": ESC_FRAC, "window_s": ESC_WINDOW_S, "hold_s": ESC_HOLD_S},
                "state_hosts": {"beacon": len(self.buf), "escalation": len(self.esc)},
                "state_note": "in memory only; empty after a restart", **self.counts,
                "r7_shadow": self.r7.info() if self.r7 is not None else {"enabled": False, "error": self.r7_error}}

    # ---- beacon v2 -------------------------------------------------------------------------------------------
    def _beacon_scores(self, rows, metas, ts) -> np.ndarray:
        out = np.full(len(rows), np.nan)
        idx, feats = [], []
        for i, m in enumerate(metas):
            if not (m and m.get("src_ip") and m.get("dst_ip") and ts[i] is not None):
                continue
            src = str(m["src_ip"])
            st = self.buf.get(src)
            if st is None:
                st = BeaconHostState()
                self.buf[src] = st
                if len(self.buf) > MAX_HOSTS:
                    self.buf.popitem(last=False)
            else:
                self.buf.move_to_end(src)
            r = rows[i]
            f = st.add(str(m["dst_ip"]), int(float(r.get("Destination Port", -1))), float(ts[i]),
                       float(r.get("Total Length of Fwd Packets", 0.0)) + float(r.get("Total Length of Bwd Packets", 0.0)),
                       float(r.get("Total Fwd Packets", 0.0)) + float(r.get("Total Backward Packets", 0.0)),
                       float(r.get("Flow Duration", 0.0)) / 1e6)
            idx.append(i)
            feats.append([f.get(c, np.nan) for c in self.b2_features])
        if idx:
            out[idx] = self.b2.predict_proba(np.asarray(feats, dtype="float32"))[:, 1]
        return out

    # ---- escalation ------------------------------------------------------------------------------------------
    def _escalate(self, src: str, t: float, base: bool, low: bool) -> Dict[str, Any]:
        h = self.esc.get(src)
        if h is None:
            h = _HostEscalation()
            self.esc[src] = h
            if len(self.esc) > MAX_HOSTS:
                self.esc.popitem(last=False)
        else:
            self.esc.move_to_end(src)
        lo = t - ESC_WINDOW_S
        h.flows.append(t)
        while h.flows and h.flows[0] <= lo:
            h.flows.popleft()
        started = False
        if base:
            h.alerts.append(t)
            while h.alerts and h.alerts[0] <= lo:
                h.alerts.popleft()
            n_in = sum(1 for x in h.alerts if lo < x <= t)
            n_all = sum(1 for x in h.flows if lo < x <= t)
            if t <= h.until:
                h.until = t + ESC_HOLD_S
            elif n_in >= ESC_K and n_in >= ESC_FRAC * n_all:
                h.until, h.since, started = t + ESC_HOLD_S, t, True
                self.counts["hosts_escalated"] += 1
        active = t <= h.until
        return {"escalated": bool(active and not base and low), "host_escalated": bool(active),
                "escalation_started": started,
                "escalated_since": h.since if active else None}

    # ---- main ------------------------------------------------------------------------------------------------
    def score_flows(self, rows: Sequence[Dict[str, float]], metas: Sequence[Optional[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """Not thread-safe (caller holds the model lock). Returns one dict per row."""
        metas = [m or {} for m in metas]
        v11m = self.v11m.score_flows(rows, metas)
        ts = [_ts_seconds(m.get("timestamp")) for m in metas]
        b2 = self._beacon_scores(rows, metas, ts)
        out = []
        for i, m in enumerate(metas):
            v = v11m[i]
            if not isinstance(v, dict) or v.get("status") != "scored" or ts[i] is None:
                out.append({"status": "no_context", "note": "no source/destination IP or no timestamp"})
                continue
            sm, sb = float(v["score"]), float(b2[i]) if np.isfinite(b2[i]) else 0.0
            v11m_alert, b2_alert = sm >= self.thr["v11m"], sb > self.thr["beacon2"]
            base = v11m_alert or b2_alert
            low = sm >= self.thr["v11m_low"] or sb > self.thr["beacon2_low"]
            e = self._escalate(str(m["src_ip"]), float(ts[i]), base, low)
            alert = base or e["escalated"]
            self.counts["scored"] += 1
            self.counts["base_alerts"] += int(base)
            self.counts["escalated_alerts"] += int(e["escalated"])
            reasons = [n for n, on in (("v11m", v11m_alert), ("beacon_v2", b2_alert), ("escalated", e["escalated"])) if on]
            out.append({"status": "scored", "alert": bool(alert), "reasons": reasons,
                        "v11m_score": round(sm, 6), "v11m_threshold": self.thr["v11m"],
                        "beacon_v2_score": round(sb, 8), "beacon_v2_threshold": self.thr["beacon2"],
                        "low_thresholds": {"v11m": self.thr["v11m_low"], "beacon_v2": self.thr["beacon2_low"]},
                        **e})
        if self.r7 is not None:
            try:
                self.r7.observe(rows, metas, ts)
            except Exception as exc:  # shadow only: never touches the decisions above
                self.r7_error = str(exc)[:300]
        return out
