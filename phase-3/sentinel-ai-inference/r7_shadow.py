"""R7 per-host self-baseline, SHADOW only (zero-day round R7, ZERO_DAY_ROUNDS.md).

It never changes a live decision: the v11m_combo result is returned unchanged, this only writes what R7 WOULD have
added to reports/r7_shadow_log.jsonl. Off switch: SENTINEL_R7_SHADOW=0 and restart Phase 3.

Same method as parity/zero_day_r7_table.py (frozen design L=16, budget 2%, threshold 7.30, floor from seen benign
windows; values in r7_shadow_config.json):
  - flows become per-host 15-min windows (host_window.py, 20 features, persistence over the host's last 24 bins);
  - a host's first L active windows are its baseline (median and 1.4826*MAD per feature, at least the floor);
  - every later window gets score = max over features of |x - median| / scale; would_alert if score >= threshold.

Live vs offline:
  - offline a window holds every flow of its 15 min; live a window is closed when the host sends a flow in a later
    bin, or when the stream clock is 2 bins past it. Flows that arrive after their window closed are counted
    (late_flows) and left out.
  - a flow needs Protocol (flow_meta "protocol"); flows without it are counted (no_protocol) and left out.
  - baselines and windows of the last 24 bins are saved in reports/r7_shadow_state.json, so a restart keeps them;
    nothing is learned from labels.
  - a host needs L=16 ACTIVE windows (at least 4 h of activity) before it is scored at all.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

import host_window as H

HERE = Path(__file__).resolve().parent
CONFIG = HERE / "r7_shadow_config.json"
REPORTS = HERE / "reports"
MAX_HOSTS = 2000
MAX_ROWS_PER_HOST = 50000
CLOSE_LAG_BINS = 2


def enabled() -> bool:
    return os.environ.get("SENTINEL_R7_SHADOW", "1").strip() not in ("0", "false", "off", "no")


class _Host:
    __slots__ = ("rows", "open_bin", "closed", "base", "med", "scale", "windows")

    def __init__(self) -> None:
        self.rows: List[tuple] = []  # endpoint rows of the last 24 bins: (bin, t, peer, dport, proto, out, inn, pk, dur)
        self.open_bin: Optional[int] = None
        self.closed: Optional[int] = None  # last closed bin
        self.base: List[List[float]] = []  # baseline windows (first L)
        self.med: Optional[np.ndarray] = None
        self.scale: Optional[np.ndarray] = None
        self.windows = 0


class R7Shadow:
    def __init__(self, config: Path = CONFIG, reports: Optional[Path] = None, load_state: bool = True) -> None:
        cfg = json.loads(Path(config).read_text(encoding="utf-8"))
        self.L, self.thr = int(cfg["L"]), float(cfg["threshold"])
        self.floor = np.array([float(cfg["floor"][f]) for f in H.FEATURES])
        self.reports = Path(reports) if reports is not None else REPORTS
        self.log_path, self.state_path = self.reports / "r7_shadow_log.jsonl", self.reports / "r7_shadow_state.json"
        self.hosts: "OrderedDict[str, _Host]" = OrderedDict()
        self.clock_bin: Optional[int] = None
        self.counts = {"flows_seen": 0, "no_protocol": 0, "late_flows": 0, "windows_closed": 0,
                       "windows_scored": 0, "would_alert_windows": 0, "hosts_with_baseline": 0}
        self.lock = threading.Lock()
        if load_state and self.state_path.exists():
            try:
                self._load()
            except Exception:  # a broken state file only means learning starts again
                self.hosts.clear()

    # ---- state ---------------------------------------------------------------------------------------------
    def _save(self) -> None:
        self.reports.mkdir(exist_ok=True)
        st = {"saved": time.time(), "clock_bin": self.clock_bin, "counts": self.counts,
              "hosts": {h: {"rows": x.rows, "open_bin": x.open_bin, "closed": x.closed, "base": x.base, "windows": x.windows}
                        for h, x in self.hosts.items()}}
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _load(self) -> None:
        st = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.clock_bin = st.get("clock_bin")
        self.counts.update(st.get("counts", {}))
        for h, d in st["hosts"].items():
            x = _Host()
            x.rows, x.open_bin, x.base, x.windows = [tuple(r) for r in d["rows"]], d["open_bin"], d["base"], d["windows"]
            x.closed = d.get("closed")
            if len(x.base) >= self.L:
                self._freeze(x)
            self.hosts[h] = x

    def _freeze(self, x: _Host) -> None:
        b = np.asarray(x.base[: self.L], dtype=float)
        x.med = np.median(b, axis=0)
        x.scale = np.maximum(1.4826 * np.median(np.abs(b - x.med), axis=0), self.floor)

    # ---- windows -------------------------------------------------------------------------------------------
    def _features(self, pending: List[tuple]) -> Dict[tuple, np.ndarray]:
        """Window features for every (host, bin) in `pending`, from one window_features call. Persistence only looks
        back (host_window.py), so later rows of the same host do not change an earlier window."""
        hosts = {h for h, _ in pending if h in self.hosts}
        parts = [pd.DataFrame(self.hosts[h].rows, columns=["bin", "t", "peer", "dport", "proto", "out", "inn", "pk",
                                                           "dur"]).assign(host=h) for h in hosts if self.hosts[h].rows]
        if not parts:
            return {}
        f = H.window_features(pd.concat(parts, ignore_index=True))
        keys = [k for k in dict.fromkeys(pending) if k[0] in hosts]
        v = np.nan_to_num(f[H.FEATURES].reindex(pd.MultiIndex.from_tuples(keys)).to_numpy(dtype=float))
        have = f.index.isin(keys)
        ok = set(f.index[have])
        return {k: v[i] for i, k in enumerate(keys) if k in ok}

    def _score(self, host: str, x: _Host, v: np.ndarray, b: int, out: List[Dict[str, Any]]) -> None:
        x.windows += 1
        self.counts["windows_closed"] += 1
        if x.med is None:
            x.base.append(v.tolist())
            if len(x.base) >= self.L:
                self._freeze(x)
                self.counts["hosts_with_baseline"] += 1
            return
        z = np.abs(v - x.med) / x.scale
        s = float(z.max())
        top = [H.FEATURES[i] for i in np.argsort(-z)[:3]]
        alert = s >= self.thr
        self.counts["windows_scored"] += 1
        self.counts["would_alert_windows"] += int(alert)
        out.append({"time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "host": host,
                    "window_start_epoch": b * H.BIN_S, "score": round(s, 3), "threshold": self.thr,
                    "would_alert": bool(alert), "top_features": top, "window_number": x.windows,
                    "mode": "shadow (no live alert)"})

    # ---- main ----------------------------------------------------------------------------------------------
    def observe(self, rows: Sequence[Dict[str, float]], metas: Sequence[Optional[Dict[str, Any]]],
                ts: Sequence[Optional[float]]) -> int:
        """Adds flows; closes finished windows; returns how many windows were scored. Never raises into the caller's
        decision (the caller wraps it)."""
        with self.lock:
            src, dst, dport, proto, secs, fb, bb, fp, bp, dur = [], [], [], [], [], [], [], [], [], []
            for r, m, t in zip(rows, metas, ts):
                m = m or {}
                if m.get("test_run"):  # replay/verify rows are not this network's traffic
                    self.counts["test_run_skipped"] = self.counts.get("test_run_skipped", 0) + 1
                    continue
                self.counts["flows_seen"] += 1
                p = m.get("protocol")
                if p in (None, "") or t is None or not m.get("src_ip") or not m.get("dst_ip"):
                    self.counts["no_protocol"] += int(p in (None, ""))
                    continue
                src.append(str(m["src_ip"])); dst.append(str(m["dst_ip"])); proto.append(p); secs.append(float(t))
                dport.append(r.get("Destination Port", -1))
                fb.append(r.get("Total Length of Fwd Packets", 0.0)); bb.append(r.get("Total Length of Bwd Packets", 0.0))
                fp.append(r.get("Total Fwd Packets", 0.0)); bp.append(r.get("Total Backward Packets", 0.0))
                dur.append(r.get("Flow Duration", 0.0))
            if not src:
                return 0
            er = H.endpoint_rows(src, dst, dport, proto, secs, fb, bb, fp, bp, dur).sort_values("t", kind="stable")
            scored: List[Dict[str, Any]] = []
            pending: List[tuple] = []
            for row in er.itertuples(index=False):
                b = int(row.bin)
                self.clock_bin = b if self.clock_bin is None else max(self.clock_bin, b)
                x = self.hosts.get(row.host)
                if x is None:
                    x = self.hosts[row.host] = _Host()
                    if len(self.hosts) > MAX_HOSTS:
                        self.hosts.popitem(last=False)
                else:
                    self.hosts.move_to_end(row.host)
                if (x.open_bin is not None and b < x.open_bin) or (x.closed is not None and b <= x.closed):
                    self.counts["late_flows"] += 1
                    continue
                if x.open_bin is not None and b > x.open_bin:
                    pending.append((row.host, x.open_bin))
                    x.closed = x.open_bin
                x.open_bin = b
                x.rows.append((b, float(row.t), str(row.peer), int(row.dport), int(row.proto), float(row.out),
                               float(row.inn), float(row.pk), float(row.dur)))
            for h, x in self.hosts.items():  # quiet hosts: close windows the stream clock has passed
                if x.open_bin is not None and self.clock_bin - x.open_bin >= CLOSE_LAG_BINS:
                    pending.append((h, x.open_bin))
                    x.closed, x.open_bin = x.open_bin, None
            feats = self._features(pending) if pending else {}
            for h, b in sorted(pending, key=lambda k: k[1]):
                if (h, b) in feats and h in self.hosts:
                    self._score(h, self.hosts[h], feats[(h, b)], b, scored)
            for h, x in self.hosts.items():  # keep only what the next windows can need (24 bins back)
                keep = (x.open_bin if x.open_bin is not None else (x.closed or 0) + 1) - H.LOOKBACK_BINS + 1
                if x.rows and (x.rows[0][0] < keep or len(x.rows) > MAX_ROWS_PER_HOST):
                    x.rows = [q for q in x.rows if q[0] >= keep][-MAX_ROWS_PER_HOST:]
            if scored:
                self.reports.mkdir(exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as f:
                    for s in scored:
                        f.write(json.dumps(s) + "\n")
            self._save()
            return len(scored)

    def info(self) -> Dict[str, Any]:
        return {"enabled": True, "mode": "shadow (never changes a live decision)", "L": self.L, "threshold": self.thr,
                "hosts": len(self.hosts), "log": str(self.log_path.name), **self.counts,
                "note": "a host is scored only after 16 active 15-min windows (at least 4 h of activity)"}
