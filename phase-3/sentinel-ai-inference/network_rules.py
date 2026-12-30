"""Network attack rules: plain counting on the packets live_traffic.py already captures. No AI, no packet content.

  ping_sweep        one computer pings many addresses
  arp_sweep         one computer asks the local network for many addresses (what a scan of a local network starts with)
  ping_flood        very many pings to one address
  port_scan         one computer tries many ports of one other
  service_sweep     one computer tries the same port on many local computers
  lateral_movement  the same, on a remote login or file sharing port (SSH, SMB, RDP, WinRM ...)
  syn_flood         very many connection attempts to one port, and most are never completed
  repeated_logins   very many new connections to one login service. Only the connections are counted: whether a password was
                    wrong is known to that computer's own log.

Limits and switches are in network_rules.json, read at start. An alert comes about 10 seconds after a limit is reached, so
that it holds the size of the attack. The same activity is reported again only if it still runs after 10 minutes.
Not found: scans slower than the limits, UDP scans, and traffic this PC cannot see.

Measured on saved recordings: network_rules_eval/REPORT.md. Taken from the group member's repository (Umair1103/Sentinel-AI,
commit b0b8500); the hotspot code was left out.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from mitre_attack import ecs_threat_block, tags_for_network
except ImportError:  # ATT&CK tags are extra information; alerting works without them
    ecs_threat_block = tags_for_network = None

CONFIG = Path(__file__).resolve().parent / "network_rules.json"
DATASET = "network_rules"
CAPTURE_FILTER = ("(ip and (tcp or udp or icmp)) or arp or "
                  "(ip6 and ((ip6[6] = 58 and ip6[40] = 128) or (ip6[6] = 6 and ip6[53] & 0x12 = 2)))")
LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "Windows RPC", 139: "SMB", 445: "SMB", 1433: "SQL Server", 3306: "MySQL",
               3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
REMOTE_PORTS = {22, 23, 135, 139, 445, 3389, 5900, 5985, 5986}
SETTLE, QUIET, REPEAT = 10.0, 300.0, 600.0
MAX_ITEMS, MAX_KEYS = 5000, 20000

# rule -> (threat type, severity, ICMP/TCP/ARP, what is counted)
KINDS: Dict[str, Tuple[str, str, int, str]] = {
    "ping_sweep": ("Ping sweep", "medium", 1, "addresses pinged"),
    "arp_sweep": ("Network sweep", "medium", 0, "local addresses asked for"),
    "ping_flood": ("DoS Ping flood", "high", 1, "pings"),
    "port_scan": ("PortScan", "high", 6, "ports tried"),
    "service_sweep": ("PortScan", "high", 6, "computers tried on the same port"),
    "lateral_movement": ("Lateral movement", "high", 6, "computers tried on a remote access port"),
    "syn_flood": ("DoS SYN flood", "high", 6, "connection attempts"),
    "repeated_logins": ("Brute force login", "high", 6, "new connections to a login service"),
}
RISK = {"high": 80.0, "medium": 50.0}


def is_local(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_link_local


def load_config(path: Path = CONFIG) -> Dict[str, Any]:
    c = json.loads(path.read_text(encoding="utf-8"))
    unknown = set(c["rules"]) - set(KINDS)
    if unknown:
        raise ValueError(f"unknown rules in {path.name}: {sorted(unknown)}")
    return c


class NetworkRules:
    """One adapter. add() every packet, flush() every second; flush returns the findings to report."""

    def __init__(self, config: Dict[str, Any]) -> None:
        self.limits = {n: (float(r["seconds"]), int(r["count"])) for n, r in config["rules"].items()
                       if config.get("enabled", True) and r.get("enabled", True)}
        self.trusted = set(config.get("trusted_sources") or [])
        self.recent: Dict[Any, Dict[Any, float]] = {}   # (rule, key) -> {item: last seen}, oldest first
        self.active: Dict[Any, Dict[str, Any]] = {}     # (rule, key) -> finding
        self.half: Dict[Any, float] = {}                # connections with a SYN and no completed handshake
        self.ticks = 0
        self.last_clean = 0.0

    # -------------------------------------------------------- packets

    def add(self, ts: float, frame: bytes) -> None:
        if not self.limits or len(frame) < 34:
            return
        kind = frame[12:14]
        if kind == b"\x08\x00":
            proto, at = frame[23], 14 + (frame[14] & 15) * 4
            if (frame[20] & 0x1F) or frame[21]:  # later IP fragments carry no ports
                return
            if proto == 6 and len(frame) > at + 13:
                flags = frame[at + 13]
                if flags & 0x12 == 0x02:
                    self._syn(ts, frame[26:30], frame[30:34], frame[at:at + 2], frame[at + 2:at + 4])
                elif flags & 0x12 == 0x10 and self.half:
                    self.half.pop(frame[26:34] + frame[at:at + 4], None)
            elif proto == 1 and len(frame) > at and frame[at] == 8:
                self._ping(ts, frame[26:30], frame[30:34])
        elif kind == b"\x86\xdd" and len(frame) > 54:
            if frame[20] == 6 and len(frame) > 67 and frame[67] & 0x12 == 0x02:
                self._syn(ts, frame[22:38], frame[38:54], frame[54:56], frame[56:58])
            elif frame[20] == 58 and frame[54] == 128:
                self._ping(ts, frame[22:38], frame[38:54])
        elif kind == b"\x08\x06" and len(frame) >= 42 and frame[20:22] == b"\0\1":
            src, dst = frame[28:32], frame[38:42]
            if src != dst and any(src):
                self._count("arp_sweep", (src,), dst, ts)

    def _ping(self, ts: float, src: bytes, dst: bytes) -> None:
        self.ticks += 1
        self._count("ping_sweep", (src,), dst, ts)
        self._count("ping_flood", (src, dst), self.ticks, ts)

    def _syn(self, ts: float, src: bytes, dst: bytes, sport: bytes, dport: bytes) -> None:
        conn, port = src + dst + sport + dport, int.from_bytes(dport, "big")
        self._count("port_scan", (src, dst), port, ts)
        a = ipaddress.ip_address(dst)
        if a.is_private or a.is_link_local:
            self._count("lateral_movement" if port in REMOTE_PORTS else "service_sweep", (src, port), dst, ts)
        if port in LOGIN_PORTS:
            self._count("repeated_logins", (src, dst, port), sport, ts)
        if len(src) == 4:  # IPv6 packets that complete a handshake are not captured, so this rule is IPv4 only
            if len(self.half) >= MAX_KEYS:
                self.half.pop(next(iter(self.half)))
            self.half[conn] = ts
            self._count("syn_flood", (dst, port), conn, ts)

    # -------------------------------------------------------- counting

    def _count(self, rule: str, key: Tuple[Any, ...], item: Any, ts: float) -> None:
        limit = self.limits.get(rule)
        if limit is None:
            return
        k = (rule, key)
        f = self.active.get(k)
        if f is not None:
            f["last"], f["events"] = ts, f["events"] + 1
            if len(f["items"]) < MAX_ITEMS:
                f["items"].add(item)
            return
        seen = self.recent.get(k)
        if seen is None:
            if len(self.recent) >= MAX_KEYS:
                self.recent.pop(next(iter(self.recent)))
            seen = self.recent[k] = {}
        seen.pop(item, None)
        seen[item] = ts
        if len(seen) < limit[1]:
            return
        for old in [i for i, t in seen.items() if ts - t > limit[0]]:
            del seen[old]
        if len(seen) < limit[1]:
            return
        if rule == "syn_flood" and sum(i in self.half for i in seen) < 0.8 * len(seen):
            return  # a busy service: the connections are completed
        self.active[k] = {"rule": rule, "key": key, "first": next(iter(seen.values())), "last": ts, "reached": ts,
                          "reported": None, "events": len(seen), "items": set(seen)}
        del self.recent[k]

    def flush(self, now: float) -> List[Dict[str, Any]]:
        out = []
        for k, f in list(self.active.items()):
            if f["reported"] is None and now - f["reached"] >= SETTLE or \
                    f["reported"] is not None and now - f["reported"] >= REPEAT and now - f["last"] < SETTLE:
                again, f["reported"] = f["reported"] is not None, now
                finding = self._finding(f, again)
                if finding["source_ip"] not in self.trusted:
                    out.append(finding)
            if now - f["last"] > QUIET and f["reported"] is not None:
                del self.active[k]
        if now - self.last_clean > 60:
            self.last_clean = now
            longest = max([w for w, _ in self.limits.values()], default=60.0)
            for k in [k for k, s in self.recent.items() if now - next(reversed(s.values())) > longest]:
                del self.recent[k]
            for k in [k for k, t in self.half.items() if now - t > QUIET]:
                del self.half[k]
        return out

    def _finding(self, f: Dict[str, Any], again: bool) -> Dict[str, Any]:
        rule, key, items = f["rule"], f["key"], f["items"]
        ip = lambda b: str(ipaddress.ip_address(b))  # noqa: E731
        threat, severity, proto, what = KINDS[rule]
        port, targets, sources = 0, [], []
        if rule in ("ping_sweep", "arp_sweep", "service_sweep", "lateral_movement"):
            src, targets = ip(key[0]), sorted((ip(i) for i in items), key=lambda x: ipaddress.ip_address(x).packed)
            dst, port = targets[0], key[1] if len(key) > 1 else 0
            size, where = len(items), f"{targets[0]} to {targets[-1]}" + (f", port {port}" if port else "")
        elif rule == "syn_flood":
            sources = [ip(s) for s, _ in Counter(i[:4] for i in items).most_common()]
            src, dst, port = sources[0], ip(key[0]), key[1]
            size, where = f["events"], f"{dst} port {port}" + (f" from {len(sources)} addresses" if len(sources) > 1 else "")
        else:
            src, dst = ip(key[0]), ip(key[1])
            port = key[2] if rule == "repeated_logins" else 0
            size = f["events"] if rule == "ping_flood" else len(items)
            where = dst + (f", {LOGIN_PORTS[port]} (port {port})" if port else "")
        if not is_local(dst):
            severity = "medium"  # outgoing: the target is somebody else's
        seconds = max(1, round(f["last"] - f["first"]))
        out = {"rule": rule, "threat_type": threat, "severity": severity, "protocol": proto, "source_ip": src,
               "destination_ip": dst, "destination_port": port, "count": size, "seconds": seconds, "first": f["first"],
               "last": f["last"], "continuing": again,
               "reason": f"{size}{'+' if len(items) >= MAX_ITEMS else ''} {what} in {seconds} s: {where}"}
        if targets:
            out["targets"] = targets[:20]
        if len(sources) > 1:
            out["sources"] = sources[:20]
        if rule == "port_scan":
            out["ports"] = sorted(items)[:50]
        return out


def build_doc(f: Dict[str, Any], iface: str, test_run: bool = False) -> Dict[str, Any]:
    """Finding -> document for sentinel-ml-alerts, with the field names the dashboard, cases and reports already read."""
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()  # noqa: E731
    doc: Dict[str, Any] = {
        "@timestamp": iso(f["last"]),
        "event": {"kind": "alert", "category": "intrusion_detection", "dataset": DATASET, "start": iso(f["first"]), "end": iso(f["last"])},
        "sentinel": {
            "prediction": "ATTACK", "alert": True, "threat_type": f["threat_type"], "severity": f["severity"],
            "risk_score": RISK[f["severity"]], "model_name": "network-rules", "flow_id": f"rule-{f['rule']}-{uuid.uuid4().hex[:12]}",
            "source_ip": f["source_ip"], "destination_ip": f["destination_ip"], "destination_port": f["destination_port"],
            "protocol": f["protocol"], "capture_file": f"live capture on {iface}", "test_run": test_run, "reasons": [f["reason"]],
            "rule": {k: f[k] for k in ("count", "seconds", "continuing", "targets", "sources", "ports") if k in f},
            "score_note": "Counting rule with a fixed limit, not an AI score.",
        },
    }
    doc["sentinel"]["rule"]["name"] = f["rule"]
    tags = tags_for_network(f["threat_type"]) if tags_for_network else []
    if tags:
        doc["threat"] = ecs_threat_block(tags)
    return doc


def store(state: Any, doc: Dict[str, Any]) -> str:
    """Write one alert with the flow receiver's account and show it on the dashboard at once. Returns its id."""
    r = state._es_post(f"{state.es_index}/_doc", json=doc)
    if not doc["sentinel"]["test_run"]:
        state.push_alert(r["_index"], r["_id"], doc)
    return r["_id"]
