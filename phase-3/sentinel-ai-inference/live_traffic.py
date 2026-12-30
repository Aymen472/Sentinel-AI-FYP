"""Continuous live path: network adapter -> CICFlowMeter -> OUR live decider (v11m_combo) -> database.

  capture    Npcap copies the TCP/UDP packets of the adapter with the default route into memory, grouped by connection. It
             only listens: it sends nothing and cannot block or change traffic.
  summariser once a minute the finished connections are piped into a throw-away container with the official CICFlowMeter (no
             network access, working folder in memory), one row per connection. Packet contents are never written to disk.
  scoring    the rows go through the flow receiver's own code (live_flow_receiver.py) to the AI service (8000) with addresses
             and start times, so v11m_combo decides and v4 stays the second opinion, exactly as for every other live flow.
             Nothing here changes a verdict.
  rules      network_rules.py counts scans, floods and repeated logins in the same packets (settings: network_rules.json).
  uploads    outgoing_volume.py counts bytes sent to the internet. Test stage: alerts go to live_spool/upload_alerts.jsonl only.

  python live_traffic.py --list                      adapters Npcap can see
  python live_traffic.py --minutes 5 --dry-run       supervised test: real traffic is scored, NOTHING is written to the database
  python live_traffic.py                             until Ctrl+C, results go to sentinel-ml-alerts
Status: live_spool/status.json    Log: live_spool/live_traffic.log
A connection is summarised when it has ended (FIN/RST), been silent, or reached 2 minutes (CICFlowMeter's own flow limit),
so results arrive one to two minutes after the traffic. This is near-live, not packet-by-packet detection.
Connection grouping and capture come from the group member's repository (Umair1103/Sentinel-AI, commit b0b8500). Left out on
purpose: the hotspot, the "is it unusual here" second check and Suricata/Zeek.
"""
from __future__ import annotations

import argparse
import ctypes as C
import io
import json
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from live_flow_receiver import ReceiverState, find_phase1_dir, resolve_es_auth_and_ca  # noqa: E402
import network_rules  # noqa: E402
import outgoing_volume  # noqa: E402

SPOOL = HERE / "live_spool"
STATUS, LOG = SPOOL / "status.json", SPOOL / "live_traffic.log"
DATASET = "live_capture"
LOCK_PORT = 48001  # bound on loopback while running, so a second copy exits at once
BATCH = 200         # flows per scoring request
MAX_WAITING = 6    # slices waiting in memory for the summariser; above this new slices are dropped (and counted)
IMAGE = "sentinel-cicflowmeter:98a5eba-slim"  # built from cicflowmeter-docker/Dockerfile.slim
SUMMARISE = ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "700m", "--tmpfs", "/work", "-e", "TZ=UTC",
             "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "-e", "JAVA_TOOL_OPTIONS=-Xmx384m", "--entrypoint", "sh", IMAGE, "-c",
             "cat > /work/live.pcap && java -Djava.library.path=/opt/cfm/lib/native -cp '/opt/cfm/lib/*' "
             "cic.cs.unb.ca.ifm.Cmd /work/live.pcap /work >&2 && cat /work/live.pcap_Flow.csv"]
PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # Ethernet

# Column names of CICFlowMeter 98a5eba -> CICIDS2017 names (same table as parity/exporter_parity.py IMPROVED_TO_V4).
COLUMNS = {
    "Src Port": "Source Port", "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets", "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets", "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length", "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count", "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size", "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk", "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk", "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate", "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward", "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

stats: Dict[str, Any] = {"started_utc": None, "dry_run": False, "iface": None, "slices_captured": 0, "slices_dropped": 0, "packets": 0, "flows_sent": 0,
                         "alerts": 0, "decided_by": {}, "reasons": {}, "v4_would_alert": 0, "seconds_behind": None, "flow_errors": 0, "last_flows_utc": None, "last_error": None,
                         "rules": None, "rule_alerts": 0}
stats_lock = threading.Lock()


def log(msg: str) -> None:
    line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}"
    if LOG.exists() and LOG.stat().st_size > 2 * 1024 * 1024:
        LOG.replace(LOG.with_suffix(".log.1"))
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    if sys.stdout:
        print(line, flush=True)


def note(**kw: Any) -> None:
    """Add to counters (int) or set values, then write status.json."""
    with stats_lock:
        for k, v in kw.items():
            stats[k] = stats[k] + v if type(v) is int and type(stats.get(k)) is int else v
        tmp = STATUS.with_suffix(".tmp")
        tmp.write_text(json.dumps({**stats, "updated_utc": datetime.now(timezone.utc).isoformat()}, indent=2), encoding="utf-8")
        try:
            os.replace(tmp, STATUS)
        except PermissionError:  # a reader has it open; the next update writes it
            pass


class Connections:
    """Holds packets per connection and hands over whole connections.

    Cutting the packet stream at fixed times would split connections, and a piece that starts with a server packet looks
    like a connection in the wrong direction. That alone made the AI flag normal downloads. So a connection is kept until
    it is finished, and a piece of a longer one always starts with a packet from the client.
    """

    MAX_AGE, IDLE_TCP, IDLE_UDP, CLOSE_WAIT = 115.0, 60.0, 30.0, 2.0

    def __init__(self) -> None:
        self.open: Dict[Any, List[Any]] = {}     # key -> [first, last, closed, bytes, packets]
        self.clients: Dict[Any, Any] = {}        # key -> (client endpoint, last seen); outlives a released piece
        self.bytes = 0

    def add(self, header: bytes, frame: bytes) -> None:
        if len(frame) < 38 or frame[12:14] != b"\x08\x00" or frame[23] not in (6, 17):
            return
        ip = 14 + (frame[14] & 15) * 4
        if (frame[20] & 0x1F) or frame[21] or len(frame) < ip + 8:  # later IP fragments carry no ports
            return
        proto = frame[23]
        src, dst = frame[26:30] + frame[ip:ip + 2], frame[30:34] + frame[ip + 2:ip + 4]
        key = (proto, src, dst) if src < dst else (proto, dst, src)
        flags = frame[ip + 13] if proto == 6 and len(frame) > ip + 13 else 0
        sec, usec = struct.unpack_from("<II", header)
        ts = sec + usec / 1e6
        c = self.open.get(key)
        if c is not None and c[2] and flags & 0x12 == 0x02:  # a new connection on the same ports
            self.clients[key] = (src, ts)
        elif c is None:
            known = self.clients.get(key)
            if flags & 0x12 == 0x02:
                client = src
            elif flags & 0x12 == 0x12:
                client = dst
            elif known is not None:
                client = known[0]
            elif proto == 6 or min(src[4:], dst[4:]) < b"\x04\x00":
                # Already running when the capture started. The client has the higher port (UDP: when the other is below 1024,
                # for example QUIC on 443; otherwise a web server looked like the client and its flow raised a false alert).
                client = src if src[4:] >= dst[4:] else dst
            else:
                client = src
            self.clients[key] = (client, ts)
            if src != client and flags & 0x12 != 0x12:
                return
            c = self.open[key] = [ts, ts, False, 0, []]
        c[1] = ts
        if flags & 0x05:
            c[2] = True
        c[3] += len(frame) + 16
        self.bytes += len(frame) + 16
        c[4].append((ts, header, frame))

    def release(self, now: float, max_bytes: int = 0, everything: bool = False) -> bytes:
        """pcap file content with all finished connections (b"" if none); above max_bytes the largest go as well."""
        done = [k for k, c in self.open.items() if everything or now - c[0] >= self.MAX_AGE
                or now - c[1] >= (self.CLOSE_WAIT if c[2] else self.IDLE_TCP if k[0] == 6 else self.IDLE_UDP)]
        if max_bytes:
            left = self.bytes - sum(self.open[k][3] for k in done)
            for k in sorted(set(self.open) - set(done), key=lambda k: -self.open[k][3]):
                if left <= max_bytes // 2:
                    break
                left -= self.open[k][3]
                done.append(k)
        packets: List[Any] = []
        for k in done:
            c = self.open.pop(k)
            self.bytes -= c[3]
            packets += c[4]
            self.clients[k] = (self.clients[k][0], c[1])
            if c[2]:
                del self.clients[k]
        for k in [k for k, v in self.clients.items() if k not in self.open and now - v[1] > 600]:
            del self.clients[k]
        if not packets:
            return b""
        packets.sort(key=lambda p: p[0])
        return b"".join([PCAP_HEADER] + [x for p in packets for x in p[1:]])


# ---------------------------------------------------------------- Npcap (wpcap.dll through ctypes, no extra package)

class _Bpf(C.Structure):
    _fields_ = [("bf_len", C.c_uint), ("bf_insns", C.c_void_p)]


def load_pcap() -> C.CDLL:
    folder = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
    if not (folder / "wpcap.dll").exists():
        raise RuntimeError("Npcap is not installed (https://npcap.com)")
    os.add_dll_directory(str(folder))
    p = C.CDLL(str(folder / "wpcap.dll"))
    p.pcap_open_live.restype = C.c_void_p
    p.pcap_open_live.argtypes = [C.c_char_p, C.c_int, C.c_int, C.c_int, C.c_char_p]
    p.pcap_next_ex.argtypes = [C.c_void_p, C.POINTER(C.c_void_p), C.POINTER(C.c_void_p)]
    p.pcap_compile.argtypes = [C.c_void_p, C.POINTER(_Bpf), C.c_char_p, C.c_int, C.c_uint]
    p.pcap_setfilter.argtypes = [C.c_void_p, C.POINTER(_Bpf)]
    p.pcap_setbuff.argtypes = [C.c_void_p, C.c_int]
    p.pcap_close.argtypes = [C.c_void_p]
    p.pcap_geterr.argtypes = [C.c_void_p]
    p.pcap_geterr.restype = C.c_char_p
    p.pcap_datalink.argtypes = [C.c_void_p]
    p.pcap_stats.argtypes = [C.c_void_p, C.c_void_p]
    return p


def dropped_packets(pcap: C.CDLL, handle: Any) -> int:
    """Packets Npcap had to drop because this program was too slow; -1 when it cannot say."""
    st = (C.c_uint * 6)()  # ps_recv, ps_drop, ps_ifdrop (Windows adds more fields)
    return int(st[1]) if pcap.pcap_stats(handle, C.byref(st)) == 0 else -1


def adapters() -> List[Dict[str, str]]:
    """Windows adapters: name, GUID (Npcap device name) and whether they carry the default route."""
    # Only connected adapters count: an unplugged card can keep an old default route.
    ps = ("$n=Get-NetAdapter -IncludeHidden | Where-Object {$_.InterfaceGuid}; $up=@($n | Where-Object {$_.Status -eq 'Up'}).ifIndex; "
          "$r=(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Where-Object {$up -contains $_.ifIndex} | "
          "Sort-Object {$_.RouteMetric+$_.InterfaceMetric} | Select-Object -First 1).ifIndex; $n | ForEach-Object "
          "{[pscustomobject]@{name=$_.Name;description=$_.InterfaceDescription;guid=$_.InterfaceGuid;status=[string]$_.Status;"
          "default=($_.ifIndex -eq $r)}} | ConvertTo-Json -Compress")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                         creationflags=0x08000000).stdout
    data = json.loads(out or "[]")
    return data if isinstance(data, list) else [data]


def pick_adapter(wanted: str) -> Dict[str, str]:
    if wanted.lower() == "loopback":
        return {"name": "loopback", "device": r"\Device\NPF_Loopback"}
    for a in adapters():
        if (wanted and wanted.lower() == a["name"].lower()) or (not wanted and a["default"]):
            return {"name": a["name"], "device": r"\Device\NPF_" + a["guid"]}
    raise RuntimeError(f"adapter not found: {wanted}" if wanted else "no adapter has a default route (network offline?)")


def open_adapter(pcap: C.CDLL, a: Dict[str, str], capture_filter: str) -> Any:
    err = C.create_string_buffer(256)
    handle = pcap.pcap_open_live(a["device"].encode(), 65535, 1, 500, err)
    if not handle:
        raise RuntimeError(f"cannot open {a['name']}: {err.value.decode(errors='replace')}")
    pcap.pcap_setbuff(handle, 16 * 1024 * 1024)
    prog = _Bpf()
    problem = None
    if pcap.pcap_compile(handle, C.byref(prog), capture_filter.encode(), 1, 0xFFFFFFFF) or pcap.pcap_setfilter(handle, C.byref(prog)):
        problem = "capture filter failed"
    elif pcap.pcap_datalink(handle) != 1:
        problem = f"{a['name']} does not deliver Ethernet frames"
    if problem:
        pcap.pcap_close(handle)
        raise RuntimeError(problem)
    return handle


def feed_rules(state: ReceiverState, findings: "queue.Queue") -> None:
    while True:
        iface, f = findings.get()
        try:
            for attempt in range(5):  # the database may be restarting
                try:
                    if not state.dry_run:
                        network_rules.store(state, network_rules.build_doc(f, iface))
                    note(rule_alerts=1)
                    log(f"rule {f['rule']}: {f['source_ip']}, {f['reason']}")
                    break
                except Exception as exc:
                    if attempt == 4:
                        raise
                    log(f"rule alert not stored yet ({exc})")
                    time.sleep(15)
        except Exception as exc:
            note(last_error=str(exc)[:300])
            log(f"rule alert lost: {f['rule']} from {f['source_ip']}, {f['reason']} ({exc})")
        finally:
            findings.task_done()


def capture(wanted: str, seconds: int, max_mb: int, slices: "queue.Queue", stop: threading.Event, deadline: float,
            findings: "queue.Queue", rule_config: Optional[Dict[str, Any]],
            volume: Optional[outgoing_volume.OutgoingVolume] = None, dry_run: bool = True) -> None:
    """Until `stop` or the deadline (time.monotonic(), inf = none). Everything still open at the deadline is handed over."""
    pcap = load_pcap()
    done = lambda: stop.is_set() or time.monotonic() >= deadline  # noqa: E731
    while not done():
        handle = None
        try:
            a = pick_adapter(wanted)
            handle = open_adapter(pcap, a, network_rules.CAPTURE_FILTER if rule_config else "ip and (tcp or udp)")
            rules = network_rules.NetworkRules(rule_config) if rule_config else None
            note(iface=a["name"], last_error=None)
            log(f"capturing on {a['name']}, finished connections every {seconds}s")
            hdr, data = C.c_void_p(), C.c_void_p()
            conns, limit, next_flush = Connections(), max_mb * 1024 * 1024, 0.0
            while not done():
                name = datetime.now(timezone.utc).strftime("live_%Y%m%dT%H%M%S")
                t_end, rc, n_packets = min(time.monotonic() + seconds, deadline), 0, 0
                while time.monotonic() < t_end and not stop.is_set() and conns.bytes < limit:
                    rc = pcap.pcap_next_ex(handle, C.byref(hdr), C.byref(data))  # 0 = nothing within 0.5 s
                    if rc < 0:
                        break
                    if rc:
                        # On Windows the packet header (sec, usec, caplen, len) is byte-identical to the pcap file record.
                        h = C.string_at(hdr, 16)
                        frame = C.string_at(data, struct.unpack_from("<I", h, 8)[0])
                        conns.add(h, frame)
                        if volume:
                            volume.add(struct.unpack_from("<I", h)[0], struct.unpack_from("<I", h, 12)[0], frame)
                        if rules:
                            rules.add(struct.unpack_from("<I", h)[0] + struct.unpack_from("<I", h, 4)[0] / 1e6, frame)
                        n_packets += 1
                    if rules and time.monotonic() >= next_flush:
                        next_flush = time.monotonic() + 1
                        for f in rules.flush(time.time()):
                            findings.put((a["name"], f))
                full = conns.bytes >= limit
                pcap_bytes = conns.release(time.time(), limit if full else 0, everything=done() or rc < 0)
                note(packets=n_packets)
                if volume:
                    try:
                        for f in volume.check(time.time()):
                            outgoing_volume.write_alert(f, a["name"], dry_run)
                            note(upload_alerts=1)
                            log(f"upload {f['source_ip']}: {f['reason']}")
                        volume.save()
                    except Exception as exc:  # the upload counter must not stop the capture
                        note(last_error=f"upload counter: {exc}"[:300])
                if pcap_bytes:
                    try:
                        slices.put_nowait((name, pcap_bytes))
                        note(slices_captured=1)
                    except queue.Full:
                        note(slices_dropped=1, last_error="summariser is not keeping up or not running")
                if rc < 0:
                    raise RuntimeError(f"capture stopped: {pcap.pcap_geterr(handle).decode(errors='replace')}")
            note(kernel_dropped=dropped_packets(pcap, handle))
        except Exception as exc:
            note(last_error=str(exc)[:300])
            log(f"capture error: {exc}; retrying in 15 s")
            stop.wait(min(15, max(0, deadline - time.monotonic())))  # adapter gone, network change, sleep: choose again
        finally:
            if handle:
                pcap.pcap_close(handle)


# ---------------------------------------------------------------- slice -> connections -> AI -> database

def summarise(pcap_bytes: bytes) -> pd.DataFrame:
    p = subprocess.run(SUMMARISE, input=pcap_bytes, capture_output=True, timeout=300, creationflags=0x08000000)
    if p.returncode:
        raise RuntimeError("summariser failed: " + p.stderr.decode(errors="replace").strip()[-250:])
    return pd.read_csv(io.BytesIO(p.stdout), low_memory=False)


def to_payloads(df: pd.DataFrame, capture_file: str) -> List[Dict[str, Any]]:
    """CICFlowMeter rows -> flow payloads in start order, the same form as post_java_flows_live.py: CICIDS2017 column names,
    addresses and the real start time. The decider's stream context, beacon windows and escalation need all three."""
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=COLUMNS)
    # The container clock is UTC; day comes first in this tool's timestamps.
    df = df.assign(_t=pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce"))
    df = df.dropna(subset=["_t"]).sort_values("_t", kind="stable").reset_index(drop=True)
    names = [c for c in df.columns if c not in ("Flow ID", "Src IP", "Dst IP", "Timestamp", "Label", "_t")]
    feats = df[names].apply(pd.to_numeric, errors="coerce").replace([float("inf"), float("-inf")], 0.0).fillna(0.0).astype(float)
    out = []
    for i, (f, s, d, t) in enumerate(zip(feats.to_dict("records"), df["Src IP"], df["Dst IP"], df["_t"])):
        ts = t.strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"features": f, "source_ip": str(s), "destination_ip": str(d), "flow_start": ts, "timestamp": ts, "dataset_timestamp": ts,
                    "flow_id": f"{capture_file}-{i}", "dataset": DATASET, "capture_file": capture_file, "test_run": False})
    return out


def not_reached(exc: Exception) -> bool:
    """No complete request arrived, so the same one can safely be made again: the service refused the connection, or Docker
    accepted it and dropped it because the service behind it was still starting (SSLEOFError)."""
    return isinstance(exc, requests.exceptions.ConnectionError) and any(k in str(exc) for k in ("NewConnectionError", "SSLEOFError"))


def score(state: ReceiverState, payloads: List[Dict[str, Any]], name: str, tries: int = 30, pause: float = 10.0) -> List[Dict[str, Any]]:
    """process_flows, but a restart of the AI service or the database (up to 5 minutes) does not lose the connections."""
    for left in range(tries - 1, -1, -1):
        try:
            return state.process_flows(payloads)
        except requests.exceptions.ConnectionError as exc:
            if not left or not not_reached(exc):
                raise
            if left == tries - 1:
                log(f"{name}: AI service or database not reached, trying again for {tries * pause:.0f} s")
            time.sleep(pause)
    return []


def count_verdicts(docs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Who decided, why, and what the v4 second opinion says (dry run only: the receiver returns the documents then)."""
    s = [d["sentinel"] for d in docs if d]
    return {"decided_by": Counter(x.get("decided_by") for x in s),
            "reasons": Counter(r for x in s if x.get("alert") for r in (x.get("combo") or {}).get("reasons", [])),
            "v4": sum(bool((x.get("v4_second_opinion") or {}).get("alert")) for x in s)}


def feed(state: ReceiverState, slices: "queue.Queue") -> None:
    while True:
        name, data = slices.get()
        try:
            t0 = time.monotonic()
            payloads = to_payloads(summarise(data), name)
            t1 = time.monotonic()
            results: List[Dict[str, Any]] = []
            for i in range(0, len(payloads), BATCH):
                results += score(state, payloads[i:i + BATCH], name)
            errors, alerts = sum(r["status"] != "ok" for r in results), sum(bool(r.get("alert")) for r in results)
            v = count_verdicts([r.get("es_doc") for r in results])
            with stats_lock:
                for k in ("decided_by", "reasons"):
                    stats[k] = dict(Counter(stats[k]) + v[k])
            taken = datetime.strptime(name, "live_%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
            behind = round((datetime.now(timezone.utc) - taken).total_seconds())
            note(flows_sent=len(results) - errors, flow_errors=errors, alerts=alerts, v4_would_alert=v["v4"], seconds_behind=float(behind),
                 last_flows_utc=datetime.now(timezone.utc).isoformat(), last_error=None)
            log(f"{name}: {len(payloads)} connections, alerts {alerts}, summarised in {t1 - t0:.1f}s, scored in {time.monotonic() - t1:.1f}s, "
                f"done {behind}s after the slice began")
            for r in results:
                if r.get("alert") and r.get("es_doc"):
                    x = r["es_doc"]["sentinel"]
                    log(f"  dry-run alert {x['severity']}: {x['source_ip']} -> {x['destination_ip']}:{x['destination_port']} {(x.get('combo') or {}).get('reasons')}")
        except Exception as exc:  # Docker, AI service or database down: this slice is lost, the next one is tried again
            note(slices_dropped=1, last_error=str(exc)[:300])
            log(f"{name}: not scored ({exc})")
        finally:
            slices.task_done()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", default="", help="adapter name; default: the one with the default route")
    ap.add_argument("--seconds", type=int, default=60, help="how often finished connections are handed over")
    ap.add_argument("--minutes", type=float, default=0, help="stop after this time (0 = run until Ctrl+C)")
    ap.add_argument("--max-mb", type=int, default=40, help="most packet data held in memory")
    ap.add_argument("--api-url", default="http://127.0.0.1:8000")
    ap.add_argument("--es-url", default="https://127.0.0.1:9200")
    ap.add_argument("--dry-run", action="store_true", help="score only; write nothing to the database or dashboard")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.list:
        for x in adapters():
            print(f"{'*' if x['default'] else ' '} {x['name']}  ({x['description']}, {x['status']})")
        return 0
    SPOOL.mkdir(exist_ok=True)
    guard = socket.socket()
    try:
        guard.bind(("127.0.0.1", LOCK_PORT))
    except OSError:
        print("live_traffic.py is already running")
        return 0
    note(started_utc=datetime.now(timezone.utc).isoformat(), dry_run=a.dry_run)
    auth, ca = resolve_es_auth_and_ca(find_phase1_dir())
    if not a.dry_run and (not auth or not ca):
        raise RuntimeError("Phase 1 .env or CA certificate not found")
    state = ReceiverState(a.api_url, a.es_url, "sentinel-ml-alerts", auth, ca, dry_run=a.dry_run)
    try:
        rule_config: Optional[Dict[str, Any]] = network_rules.load_config()
    except (OSError, ValueError, KeyError) as exc:  # a typing error in the settings must not stop the AI detection
        rule_config = None
        log(f"network rules are off: network_rules.json cannot be used ({exc})")
    if rule_config and not rule_config.get("enabled", True):
        rule_config = None
    volume = outgoing_volume.start(log)
    note(rules="on" if rule_config else "off", upload_counter="on" if volume else "off")
    stop, slices, findings = threading.Event(), queue.Queue(maxsize=MAX_WAITING), queue.Queue()
    threading.Thread(target=feed, args=(state, slices), daemon=True).start()
    threading.Thread(target=feed_rules, args=(state, findings), daemon=True).start()
    try:
        capture(a.iface, a.seconds, a.max_mb, slices, stop, time.monotonic() + a.minutes * 60 if a.minutes else float("inf"), findings, rule_config,
                volume, a.dry_run)
        slices.join()
        findings.join()
    except KeyboardInterrupt:
        stop.set()
    log("stopped: " + json.dumps({k: v for k, v in stats.items() if k not in ("started_utc", "last_flows_utc")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
