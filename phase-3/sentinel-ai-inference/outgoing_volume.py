"""Large uploads: counts bytes between local computers and the internet and reports unusually large amounts.

live_traffic.py calls add() for every captured packet and check() after every slice. Only addresses and byte counts are kept,
no content. Rule (settings: outgoing_volume.json): within 60 minutes one computer sent at least
  mb_per_destination to one internet address, or mb_all_destinations to all of them together,
counting only addresses that received more than they sent back, and at least times_usual x its own usual busiest hour.
"Usual" is the 95th percentile of its earlier hours and needs 24 of them; before that only the fixed limits work.

TEST STAGE: alerts go to live_spool/upload_alerts.jsonl and nowhere else: not to the database, the dashboard, the cases or the
security score. Limits: IPv6 is not counted. A large upload is a sign, not proof: a cloud backup looks the same (add its
address to trusted_destinations). Uploads below the limits, or spread over many hours, are not seen.
Counter and limits come from the group member's repository (Umair1103/Sentinel-AI, commit b0b8500).
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
CONFIG = HERE / "outgoing_volume.json"
STATE = HERE / "live_spool" / "outgoing_volume_state.json"
ALERTS = HERE / "live_spool" / "upload_alerts.jsonl"
MB = 1_000_000
MAX_PAIRS = 20000  # per minute; more than this is a scan, which network_rules.py reports
HISTORY_HOURS, MIN_HISTORY = 14 * 24, 24


def load_config(path: Path = CONFIG) -> Dict[str, Any]:
    c = json.loads(path.read_text(encoding="utf-8"))
    for k in ("mb_per_destination", "mb_all_destinations", "times_usual"):
        if isinstance(c[k], bool) or not isinstance(c[k], (int, float)) or c[k] <= 0:
            raise ValueError(f"{k} must be a number above 0")
    c["trusted_destinations"] = [ipaddress.ip_network(x) for x in c.get("trusted_destinations", [])]
    return c


def usual_peak(hours: Dict[int, int], this_hour: int) -> int:
    """95th percentile of the earlier hours; 0 while fewer than 24 are known."""
    past = sorted(v for h, v in hours.items() if h < this_hour)
    return past[int(len(past) * 0.95)] if len(past) >= MIN_HISTORY else 0


class OutgoingVolume:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.cfg = config
        self.minutes: Dict[int, Dict[Tuple[bytes, bytes], List[int]]] = {}  # minute -> (local, internet) -> [out, in]
        self.hours: Dict[str, Dict[int, int]] = {}                          # local address -> hour -> bytes out
        self.told: Dict[str, float] = {}                                    # local address -> time of its last alert
        self.counted = -1                                                   # newest minute already added to hours
        self.known: Dict[bytes, bool] = {}

    def _internet(self, addr: bytes) -> bool:
        if addr not in self.known:
            if len(self.known) > 50000:
                self.known.clear()
            a = ipaddress.IPv4Address(addr)
            self.known[addr] = a.is_global and not a.is_multicast
        return self.known[addr]

    def add(self, ts: float, size: int, frame: bytes) -> None:
        """size = length on the wire. The length inside the packet is not used: Windows may leave it 0 on large sends."""
        if frame[12:14] != b"\x08\x00" or len(frame) < 34:
            return
        src, dst = frame[26:30], frame[30:34]
        out = self._internet(dst)
        if out == self._internet(src):  # both inside, or both outside
            return
        pairs = self.minutes.setdefault(int(ts // 60), {})
        key = (src, dst) if out else (dst, src)
        n = pairs.get(key)
        if n is None:
            if len(pairs) >= MAX_PAIRS:
                return
            n = pairs[key] = [0, 0]
        n[0 if out else 1] += size

    def check(self, now: float) -> List[Dict[str, Any]]:
        """Findings for the finished minutes of the last hour. One alert per computer and hour."""
        this = int(now // 60)
        for m in sorted(k for k in self.minutes if self.counted < k < this):
            for (s, _), n in self.minutes[m].items():
                h = self.hours.setdefault(socket.inet_ntoa(s), {})
                h[m // 60] = h.get(m // 60, 0) + n[0]
            self.counted = m
        for m in [k for k in self.minutes if k < this - 60]:
            del self.minutes[m]
        for s in list(self.hours):
            self.hours[s] = {h: v for h, v in self.hours[s].items() if h > this // 60 - HISTORY_HOURS}
            if not self.hours[s]:
                del self.hours[s]
        per: Dict[str, Dict[str, List[int]]] = {}
        for m, pairs in self.minutes.items():
            if m < this:
                for (s, d), n in pairs.items():
                    t = per.setdefault(socket.inet_ntoa(s), {}).setdefault(socket.inet_ntoa(d), [0, 0])
                    t[0] += n[0]
                    t[1] += n[1]
        found = []
        for src, dsts in per.items():
            sent = {d: n[0] for d, n in dsts.items()
                    if n[0] > n[1] and not any(ipaddress.ip_address(d) in x for x in self.cfg["trusted_destinations"])}
            if not sent or now - self.told.get(src, 0) < 3600:
                continue
            top, total = max(sent, key=lambda k: sent[k]), sum(sent.values())
            single = sent[top] >= self.cfg["mb_per_destination"] * MB
            usual = usual_peak(self.hours.get(src, {}), this // 60)
            amount = sent[top] if single else total
            if not (single or total >= self.cfg["mb_all_destinations"] * MB) or total < self.cfg["times_usual"] * usual:
                continue
            self.told[src] = now
            where = top if single else f"{len(sent)} internet addresses"
            found.append({"time": now, "rule": "large_upload", "source_ip": src, "destination_ip": top, "bytes": amount, "usual_bytes": usual,
                          "reason": f"{amount / MB:.0f} MB sent to {where} within an hour"
                          + (f" (its usual busiest hour: {usual / MB:.0f} MB)" if usual else " (no usual amount known yet)")})
        return found

    def save(self, path: Path = STATE) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"hours": self.hours, "told": self.told}), encoding="utf-8")
        os.replace(tmp, path)

    def load(self, path: Path = STATE) -> None:
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            self.hours = {s: {int(h): int(v) for h, v in x.items()} for s, x in d["hours"].items()}
            self.told = {s: float(t) for s, t in d["told"].items()}


def write_alert(f: Dict[str, Any], iface: str, dry_run: bool, path: Path = ALERTS) -> None:
    row = {"time_utc": datetime.fromtimestamp(f["time"], timezone.utc).isoformat(), **{k: v for k, v in f.items() if k != "time"},
           "adapter": iface, "dry_run": dry_run, "stage": "test, not part of the security score",
           "mitre": "T1048 Exfiltration Over Alternative Protocol (possible)"}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def start(log: Any) -> Optional[OutgoingVolume]:
    """For live_traffic.py. A mistake in the settings or the saved state must never stop the capture."""
    try:
        cfg = load_config()
        if not cfg.get("enabled", True):
            return None
        v = OutgoingVolume(cfg)
    except (OSError, ValueError, KeyError) as exc:
        log(f"upload counter is off: outgoing_volume.json cannot be used ({exc})")
        return None
    try:
        v.load()
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        log(f"upload counter starts without history ({exc})")
    return v
