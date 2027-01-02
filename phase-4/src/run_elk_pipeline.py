"""Connect Phase 4 Insider Threat Engine to Phase 1 Elasticsearch & Kibana."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import requests

SRC_DIR = Path(__file__).resolve().parent
PHASE4_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from insider_engine import InsiderThreatEngine  # noqa: E402
from data_theft_signals import is_usb_connect, summarize_data_theft, watched_folders  # noqa: E402
from live_rules import STRONG_REASONS, is_service_identity, load_baseline, score_live  # noqa: E402
from slow_theft import RULES_VERSION  # noqa: E402
from windows_cmdline_signals import has_attack_signature, ps_volume, strong_signals, summarize_4688  # noqa: E402

LOGON_EVENT_IDS = {"4624", "4625", "4634", "4647", "4648", "4768", "4769", "4771", "4776"}

try:  # ATT&CK tagging is metadata only; scoring/alert counts are unaffected
    from mitre_attack import ecs_threat_block, tags_for_insider  # noqa: E402
except Exception:  # pragma: no cover
    ecs_threat_block = None
    tags_for_insider = None


def find_phase1_dir(explicit: Optional[Path] = None) -> Optional[Path]:
    """Locate Phase 1 'Sentinel AI' directory containing .env and CA cert."""
    candidates: List[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    candidates.extend(
        [
            PHASE4_ROOT.parent / "phase-1" / "Sentinel AI",
            Path.home() / "Downloads" / "Sentinel_AI project" / "phase-1" / "Sentinel AI",
        ]
    )
    for c in candidates:
        if (c / "docker-compose.yml").exists():
            return c
    return None


def parse_env_file(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def resolve_es_auth_and_ca(phase1_dir: Optional[Path]) -> Tuple[Tuple[str, str], Path]:
    # Least privilege: prefer the dedicated sentinel_ueba_writer account; fall back to elastic
    # only when the service-account variables are not configured yet.
    env_vals = parse_env_file(phase1_dir / ".env") if phase1_dir is not None else {}
    user = (os.environ.get("SENTINEL_UEBA_ES_USER") or env_vals.get("SENTINEL_UEBA_ES_USER") or "").strip()
    password = (os.environ.get("SENTINEL_UEBA_ES_PASSWORD") or env_vals.get("SENTINEL_UEBA_ES_PASSWORD") or "").strip()
    if not (user and password):
        user = "elastic"
        password = (os.environ.get("ELASTIC_PASSWORD") or env_vals.get("ELASTIC_PASSWORD") or "").strip()
    ca_path: Optional[Path] = None
    if phase1_dir is not None:
        candidate_ca = phase1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
        if candidate_ca.exists():
            ca_path = candidate_ca

    if not password:
        raise RuntimeError(
            "ELASTIC_PASSWORD not found. Set ELASTIC_PASSWORD env var or provide --phase1-dir with .env."
        )
    if ca_path is None:
        raise FileNotFoundError(
            "elasticsearch-ca.pem not found. Ensure Phase 1 directory exists or pass --phase1-dir."
        )
    return (user, password), ca_path


def bulk_index_docs(
    es_url: str,
    index_name: str,
    docs: List[Dict[str, Any]],
    auth: Tuple[str, str],
    ca_path: Path,
    doc_ids: Optional[List[Optional[str]]] = None,
) -> Dict[str, Any]:
    """Index alert/event documents into Elasticsearch via _bulk API with TLS verification."""
    if not docs:
        return {"indexed": 0, "errors": False}

    lines: List[str] = []
    for idx, doc in enumerate(docs):
        meta: Dict[str, Any] = {"_index": index_name}
        if doc_ids and idx < len(doc_ids) and doc_ids[idx]:
            meta["_id"] = doc_ids[idx]
        lines.append(json.dumps({"index": meta}))
        lines.append(json.dumps(doc))
    payload = "\n".join(lines) + "\n"

    resp = requests.post(
        f"{es_url.rstrip('/')}/_bulk",
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/x-ndjson"},
        auth=auth,
        verify=str(ca_path),
        timeout=30,
    )
    resp.raise_for_status()
    body = resp.json()
    return {"indexed": len(docs), "errors": bool(body.get("errors", False)), "took_ms": body.get("took")}


def fetch_auth_events_as_sessions(
    es_url: str,
    hours: int,
    auth: Tuple[str, str],
    ca_path: Path,
    engine: InsiderThreatEngine,
) -> List[Dict[str, Any]]:
    """Query sentinel-auth-* events from Phase 1 ES and aggregate into session feature dicts."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    query = {
        "size": 1000,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"range": {"@timestamp": {"gte": since}}},
    }
    resp = requests.post(
        f"{es_url.rstrip('/')}/sentinel-auth-*/_search",
        json=query,
        auth=auth,
        verify=str(ca_path),
        timeout=30,
    )
    resp.raise_for_status()
    hits = resp.json().get("hits", {}).get("hits", [])
    if not hits:
        return []

    # Group by user.name
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for h in hits:
        src = h.get("_source", {})
        uname = src.get("user", {}).get("name") or src.get("username") or "unknown"
        grouped.setdefault(str(uname), []).append(src)

    g_stats = engine.baseline_transformer.global_stats
    sessions: List[Dict[str, Any]] = []
    for uname, events in grouped.items():
        timestamps = []
        ips = set()
        failed = 0
        for ev in events:
            ts_str = ev.get("@timestamp")
            if ts_str:
                try:
                    timestamps.append(datetime.fromisoformat(ts_str.replace("Z", "+00:00")))
                except ValueError:
                    pass
            ip = ev.get("source", {}).get("ip") or ev.get("source_ip")
            if ip:
                ips.add(str(ip))
            outcome = str(ev.get("event", {}).get("outcome") or ev.get("status") or "").lower()
            if outcome in {"failure", "failed", "fail", "denied"}:
                failed += 1

        latest_ts = max(timestamps) if timestamps else datetime.now(timezone.utc)
        login_hour = latest_ts.hour
        is_weekend = 1 if latest_ts.weekday() >= 5 else 0
        off_hours_flag = 1 if (login_hour < 7 or login_hour > 20 or is_weekend == 1) else 0

        # For metrics absent from auth.log (DB queries, downloads), use training global normal means
        # so auth-only ingestion does not create artificial zero-value outliers.
        sessions.append(
            {
                "timestamp": latest_ts.isoformat(),
                "user_id": uname,
                "role": engine.baseline_transformer.user_roles.get(uname, "analyst"),
                "source_ip": sorted(ips)[0] if ips else None,
                "login_hour": login_hour,
                "is_weekend": is_weekend,
                "failed_logins": failed,
                "db_queries": round(g_stats["db_queries"]["mean"], 2),
                "files_downloaded": round(g_stats["files_downloaded"]["mean"], 2),
                "unique_ips": max(len(ips), 1),
                "session_duration_min": round(g_stats["session_duration_min"]["mean"], 2),
                "data_volume_mb": round(g_stats["data_volume_mb"]["mean"], 2),
                "distinct_systems_accessed": round(g_stats["distinct_systems_accessed"]["mean"], 2),
                "off_hours_flag": off_hours_flag,
            }
        )
    return sessions


PAGE = 10000  # Elasticsearch's limit per search
MAX_PAGES = 50


def fetch_all_events(es_url: str, filters: List[Dict[str, Any]], start: str, end: str, auth: Tuple[str, str],
                     ca_path: Path, fields: Optional[List[str]] = None, index: str = "sentinel-windows-*") -> Tuple[List[Dict[str, Any]], bool]:
    """Every Windows event in [start, end), newest first, and whether the list is complete.

    One search returns at most PAGE events. Until 2026-12-19 only that first page was scored, so in a busy hour the early
    events dropped out of later runs and an alert could disappear. Each further page starts at the oldest time of the page
    before (inclusive, so events of the same millisecond are not lost) and repeated documents are skipped.
    """
    hits: List[Dict[str, Any]] = []
    seen = set()
    upper = {"lt": end}
    for _ in range(MAX_PAGES):
        query = {"size": PAGE, "sort": [{"@timestamp": {"order": "desc"}}],
                 "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": start, **upper}}}, *filters]}}}
        if fields:  # only these fields of each event
            query["_source"] = fields
        resp = requests.post(f"{es_url.rstrip('/')}/{index}/_search", json=query, auth=auth, verify=str(ca_path), timeout=120)
        resp.raise_for_status()
        page = resp.json().get("hits", {}).get("hits", [])
        new = [h for h in page if (h.get("_index"), h.get("_id") or id(h)) not in seen]
        seen.update((h.get("_index"), h.get("_id") or id(h)) for h in new)
        hits += new
        if len(page) < PAGE:
            return hits, True
        oldest = page[-1]["_source"]["@timestamp"]
        if not new or upper.get("lte") == oldest:  # a whole page inside one millisecond: cannot go further back
            return hits, False
        upper = {"lte": oldest}
    return hits, False


def keep_stored(stored: Optional[Dict[str, Any]], new: Dict[str, Any]) -> bool:
    """True when the stored document of this user and hour is an alert and the new score is lower or no alert."""
    old_s, new_s = (stored or {}).get("sentinel") or {}, new.get("sentinel") or {}
    if not old_s.get("alert"):
        return False
    return not new_s.get("alert") or float(new_s.get("risk_score") or 0) < float(old_s.get("risk_score") or 0)


def index_live_docs(es_url: str, index_name: str, docs: List[Dict[str, Any]], doc_ids: List[str], auth: Tuple[str, str],
                    ca_path: Path) -> Dict[str, Any]:
    """Write one document per user and hour without ever losing an alert.

    The hour is scored again every 10 minutes with more events, so a newer result normally replaces the stored one. A stored
    alert stays when the new score is lower; the new score is then kept beside it as sentinel.last_rescore. The sequence
    numbers make a write fail, not overwrite, when another run changed the document in between (the next run repeats it).
    """
    base, kw = es_url.rstrip("/"), {"auth": auth, "verify": str(ca_path), "timeout": 30}
    r = requests.post(f"{base}/{index_name}/_mget", json={"ids": doc_ids}, **kw)
    stored: Dict[str, Dict[str, Any]] = {}
    if r.status_code != 404:  # 404: the index does not exist yet
        r.raise_for_status()
        for d in r.json().get("docs", []):
            if d.get("error"):
                raise RuntimeError("the stored insider documents could not be read; nothing was written")
            if d.get("found"):
                stored[d["_id"]] = d
    lines, kept = [], 0
    for doc, did in zip(docs, doc_ids):
        old, meta = stored.get(did), {"_index": index_name, "_id": did}
        if old is None:
            op = {"create": meta}
        else:
            op = {"index": {**meta, "if_seq_no": old["_seq_no"], "if_primary_term": old["_primary_term"]}}
            if keep_stored(old["_source"], doc):
                new_s, doc = doc["sentinel"], old["_source"]
                doc["sentinel"]["last_rescore"] = {"risk_score": new_s["risk_score"], "severity": new_s["severity"], "alert": new_s["alert"],
                                                   "windows_events_analyzed": new_s.get("windows_events_analyzed"),
                                                   "at": datetime.now(timezone.utc).isoformat()}
                kept += 1
        lines += [json.dumps(op), json.dumps(doc)]
    resp = requests.post(f"{base}/_bulk", data=("\n".join(lines) + "\n").encode("utf-8"),
                         headers={"Content-Type": "application/x-ndjson"}, **kw)
    resp.raise_for_status()
    body = resp.json()
    bad = sum(1 for i in body.get("items", []) for v in i.values() if v.get("status", 200) >= 300)
    return {"indexed": len(docs) - bad, "errors": bool(body.get("errors", False)), "took_ms": body.get("took"), "alerts_kept": kept}


def event_actor(src: Dict[str, Any], fallback_operator: str) -> str:
    """Account an event is credited to; "SYSTEM" for every machine or service identity."""
    winlog = src.get("winlog", {}) or {}
    ev_data = winlog.get("event_data", {}) or {}

    # Attribute each event to the account that ACTED: the target for logon events (4624/4625/...), otherwise the
    # subject (e.g. 4688 process creation, 4798/4799 group enumeration), falling back to the target when the
    # subject is a machine account or empty (a UAC "Run as administrator" 4688 has Subject = MACHINE$).
    code = str(winlog.get("event_id") or (src.get("event") or {}).get("code") or "")
    tgt = str(ev_data.get("TargetUserName") or "").strip()
    subj = str(ev_data.get("SubjectUserName") or "").strip()
    tgt = "" if tgt == "-" else tgt
    subj = "" if (subj == "-" or subj.endswith("$")) else subj
    if code in LOGON_EVENT_IDS:
        actor = tgt or subj
    elif code == "4688":
        actor = subj or tgt
    else:  # e.g. 4798/4799 run by the machine account: the target is the enumerated account, not an actor
        actor = subj
    raw_user = (
        actor
        or (src.get("user") or {}).get("name")
        or (winlog.get("user") or {}).get("name")
        or ""
    )
    uname = str(raw_user).strip()
    if uname in {"", "-"} and str(winlog.get("channel") or "") == "Windows PowerShell":
        uname = fallback_operator  # this channel carries no account; the interactive user runs it
    elif is_usb_connect(src):
        uname = fallback_operator  # logged by the machine account, but a person at the PC plugged it in
    elif is_service_identity(uname):
        uname = "SYSTEM"  # judged by the attack rules only, never credited to the operator
    return uname


PS_EVENT_IDS = {"400", "403", "600", "800", "4103", "4104"}


def fetch_windows_events_as_sessions(
    es_url: str,
    hours: int,
    host_filter: Optional[str],
    auth: Tuple[str, str],
    ca_path: Path,
    engine: InsiderThreatEngine,
    window: Optional[Tuple[datetime, datetime]] = None,
    extra_filters: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Query live sentinel-windows-* Winlogbeat events and aggregate per-(host, user) sessions.

    window=(start, end) scores exactly [start, end) instead of the last `hours`; the scheduled job uses aligned
    clock-hour windows so a user's document id (user + hour) is stable and re-runs update one document instead of duplicating it.
    """
    now = datetime.now(timezone.utc)
    start, end = window if window else (now - timedelta(hours=hours), now)
    filters = ([{"term": {"host.name.keyword": host_filter}}] if host_filter else []) + (extra_filters or [])
    hits, complete = fetch_all_events(es_url, filters, start.isoformat(), end.isoformat(), auth, ca_path)
    if not hits:
        return [], []

    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    fallback_operator = os.environ.get("USERNAME", "local-operator")
    seen_records = set()

    for h in hits:
        src = h.get("_source", {})
        host_name = str(src.get("host", {}).get("name") or host_filter or socket.gethostname())
        rec_id = (src.get("winlog") or {}).get("record_id")
        if rec_id is not None:  # some Windows events are indexed twice; count each record once
            rec_key = (host_name, str((src.get("winlog") or {}).get("channel")), str(rec_id))
            if rec_key in seen_records:
                continue
            seen_records.add(rec_key)
        uname = event_actor(src, fallback_operator)
        grouped.setdefault((host_name, uname), []).append(src)

    g_stats = engine.baseline_transformer.global_stats
    sessions: List[Dict[str, Any]] = []
    meta_list: List[Dict[str, Any]] = []

    folders = watched_folders()
    for (host_name, uname), events in grouped.items():
        strong = {k: 0 for k in STRONG_REASONS}
        timestamps: List[datetime] = []
        ips = set()
        channels = set()
        failed = 0
        priv_4672 = 0
        proc_4688 = 0
        ps_events = 0
        suspicious_ps = 0
        ps_messages: List[str] = []
        for ev in events:
            ts_str = ev.get("@timestamp")
            if ts_str:
                try:
                    timestamps.append(datetime.fromisoformat(ts_str.replace("Z", "+00:00")))
                except ValueError:
                    pass
            winlog = ev.get("winlog", {}) or {}
            ch = str(winlog.get("channel") or "")
            if ch:
                channels.add(ch)
            ev_id = str(winlog.get("event_id") or ev.get("event", {}).get("code") or "")
            if ev_id == "4625":
                failed += 1
            elif ev_id == "4672":
                priv_4672 += 1
            elif ev_id == "4688":
                proc_4688 += 1
            if ch == "Windows PowerShell" or ev_id in PS_EVENT_IDS:
                ps_events += 1
                ps_messages.append(str(ev.get("message") or ""))
                blob = " ".join([str(ev.get("message") or ""), *map(str, (winlog.get("event_data") or {}).values())])
                if has_attack_signature(blob):
                    suspicious_ps += 1
            for kind in strong_signals(ev):
                strong[kind] += 1
            ip = (winlog.get("event_data", {}) or {}).get("IpAddress") or (ev.get("source") or {}).get("ip")
            if ip and str(ip).strip() not in {"-", "", "127.0.0.1", "::1"}:
                ips.add(str(ip).strip())

        cmd_sig = summarize_4688(events)
        suspicious_ps += cmd_sig["encoded_ps_4688"]
        theft = summarize_data_theft(events, folders)
        if uname == "SYSTEM":
            theft["protected_files_read"] = 0  # antivirus, search indexing and backup read every file
        if uname == "SYSTEM" and not (suspicious_ps or any(strong.values()) or theft["usb_files_written"] or theft["exfil_commands"]):
            continue  # nothing to judge: no human behaviour and no attack rule
        latest_ts = max(timestamps) if timestamps else datetime.now(timezone.utc)
        earliest_ts = min(timestamps) if timestamps else latest_ts
        local_ts = latest_ts.astimezone()
        login_hour = local_ts.hour
        is_weekend = 1 if local_ts.weekday() >= 5 else 0
        off_hours_flag = 1 if (login_hour < 7 or login_hour > 20 or is_weekend == 1) else 0
        if len(timestamps) >= 2:
            dur_min = round(max(1.0, min(480.0, (latest_ts - earliest_ts).total_seconds() / 60.0)), 2)
        else:
            dur_min = round(g_stats["session_duration_min"]["mean"], 2)

        user_id = f"{host_name}\\{uname}"
        role = engine.baseline_transformer.user_roles.get(uname, "analyst")
        sessions.append(
            {
                "timestamp": latest_ts.isoformat(),
                "user_id": user_id,
                "role": role,
                "source_ip": sorted(ips)[0] if ips else "127.0.0.1",
                "login_hour": login_hour,
                "is_weekend": is_weekend,
                "failed_logins": failed,
                "db_queries": round(g_stats["db_queries"]["mean"], 2),
                "files_downloaded": round(g_stats["files_downloaded"]["mean"], 2),
                "unique_ips": max(len(ips), 1),
                "session_duration_min": dur_min,
                "data_volume_mb": round(g_stats["data_volume_mb"]["mean"], 2),
                "distinct_systems_accessed": round(g_stats["distinct_systems_accessed"]["mean"], 2),
                "off_hours_flag": off_hours_flag,
            }
        )
        safe_uid = f"{host_name}-{uname}".replace(" ", "_").replace("\\", "_")
        meta_list.append(
            {
                "host_name": host_name,
                "windows_events_analyzed": len(events),
                "events_complete": complete,
                "channels": sorted(channels),
                "doc_id": f"live-win-{safe_uid}-{latest_ts.strftime('%Y%m%d%H')}",
                "windows_signals": {
                    "failed_4625": failed,
                    "priv_4672": priv_4672,
                    "proc_4688": proc_4688,
                    "ps_events": ps_events,
                    "ps_volume": ps_volume(ps_messages),
                    "suspicious_ps": suspicious_ps,
                    "encoded_ps_4688": cmd_sig["encoded_ps_4688"],
                    "recon_kinds": cmd_sig["recon_kinds"],
                    "elevation_4688": cmd_sig["elevation_4688"],
                    **{k: v for k, v in theft.items() if v},
                    **{k: v for k, v in strong.items() if v},
                },
            }
        )
    return sessions, meta_list


def load_batch_records(input_path: Path) -> List[Dict[str, Any]]:
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if input_path.suffix.lower() == ".jsonl":
        records = []
        for line in input_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
        return records
    df = pd.read_csv(input_path)
    return df.to_dict(orient="records")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 4 Insider Threat ELK Pipeline.")
    parser.add_argument("--mode", choices=["batch", "live-auth", "live-windows", "health"], default="batch")
    parser.add_argument(
        "--input",
        type=Path,
        default=PHASE4_ROOT / "data" / "sentinel_v3" / "test_sample.csv",
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=PHASE4_ROOT / "models" / "insider_model_bundle.pkl",
    )
    parser.add_argument("--phase1-dir", type=Path, default=None)
    parser.add_argument("--es-url", default="https://127.0.0.1:9200")
    parser.add_argument("--index", default="sentinel-insider-alerts")
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--host", default=None, help="Host filter for --mode live-windows (default: current host)")
    parser.add_argument("--window-start", default=None, help="live-windows: score events from this ISO UTC time (with --window-end)")
    parser.add_argument("--window-end", default=None, help="live-windows: score events before this ISO UTC time")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--dry-run-out",
        type=Path,
        default=PHASE4_ROOT / "reports" / "sample_elk_alerts.jsonl",
    )
    args = parser.parse_args()

    phase1_dir = find_phase1_dir(args.phase1_dir)

    if args.mode == "health":
        auth, ca_path = resolve_es_auth_and_ca(phase1_dir)
        health = requests.get(
            f"{args.es_url.rstrip('/')}/_cluster/health",
            auth=auth,
            verify=str(ca_path),
            timeout=15,
        )
        health.raise_for_status()
        cnt_resp = requests.get(
            f"{args.es_url.rstrip('/')}/{args.index}/_count",
            auth=auth,
            verify=str(ca_path),
            timeout=15,
        )
        count = cnt_resp.json().get("count", 0) if cnt_resp.status_code == 200 else 0
        print(json.dumps({"cluster": health.json().get("status"), "index": args.index, "doc_count": count}, indent=2))
        return

    engine = InsiderThreatEngine.load(args.model)

    meta_list: List[Dict[str, Any]] = []
    if args.mode == "batch":
        records = load_batch_records(args.input)
    elif args.mode == "live-auth":
        auth, ca_path = resolve_es_auth_and_ca(phase1_dir)
        records = fetch_auth_events_as_sessions(args.es_url, args.hours, auth, ca_path, engine)
    else:
        auth, ca_path = resolve_es_auth_and_ca(phase1_dir)
        target_host = args.host or socket.gethostname()
        window = None
        if args.window_start or args.window_end:
            if not (args.window_start and args.window_end):
                parser.error("--window-start and --window-end go together")
            window = tuple(datetime.fromisoformat(v.replace("Z", "+00:00")).astimezone(timezone.utc)
                           for v in (args.window_start, args.window_end))
        records, meta_list = fetch_windows_events_as_sessions(
            args.es_url, args.hours, target_host, auth, ca_path, engine, window=window
        )

    if not records:
        print(json.dumps({"mode": args.mode, "total_scored": 0, "message": "No records found to score."}))
        return

    df_in = pd.DataFrame(records)
    scored_df = engine.score_dataframe(df_in)

    ecs_docs: List[Dict[str, Any]] = []
    doc_ids: List[Optional[str]] = []
    sev_counts = Counter()
    alert_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()
    baselines = load_baseline() if args.mode == "live-windows" else {}
    for idx, (rec, (_, sc)) in enumerate(zip(records, scored_df.iterrows())):
        rec_with_ts = dict(rec)
        rec_with_ts.setdefault("timestamp", now_iso)
        score_dict = {
            "raw_anomaly_score": float(sc["raw_anomaly_score"]),
            "ml_score": float(sc["ml_score"]),
            "baseline_score": float(sc["baseline_score"]),
            "risk_score": float(sc["risk_score"]),
            "severity": str(sc["severity"]),
            "alert": bool(sc["alert"]),
            "reasons": list(sc["reasons"]),
        }
        win_meta = meta_list[idx] if (args.mode == "live-windows" and idx < len(meta_list)) else None
        if win_meta:
            uid = str(rec_with_ts["user_id"])
            score_dict = score_live(score_dict, win_meta.get("windows_signals", {}), uid.split("\\")[-1],
                                    int(rec_with_ts["login_hour"]), baselines.get(uid))

        sev_counts[score_dict["severity"]] += 1
        if score_dict["alert"]:
            alert_count += 1
        ecs_doc = engine.to_es_alert(rec_with_ts, score_dict)
        if score_dict["alert"] and tags_for_insider is not None:
            attack_tags = tags_for_insider(score_dict["reasons"])
            if attack_tags:
                ecs_doc["threat"] = ecs_threat_block(attack_tags)
        if win_meta:
            ecs_doc["host"] = {"name": win_meta["host_name"]}
            ecs_doc["event"]["dataset"] = "sentinel.insider_threat_live_windows"
            ecs_doc["sentinel"]["windows_events_analyzed"] = win_meta["windows_events_analyzed"]
            ecs_doc["sentinel"]["channels"] = win_meta["channels"]
            ecs_doc["sentinel"]["events_complete"] = win_meta["events_complete"]
            ecs_doc["sentinel"]["windows_signals"] = win_meta["windows_signals"]
            ecs_doc["sentinel"]["model_risk_score"] = score_dict["model_risk_score"]
            ecs_doc["sentinel"]["context"] = score_dict["context"]
            ecs_doc["sentinel"]["rules_version"] = RULES_VERSION
            doc_ids.append(win_meta["doc_id"])
        elif idx < len(meta_list):
            m = meta_list[idx]
            ecs_doc["host"] = {"name": m["host_name"]}
            ecs_doc["event"]["dataset"] = "sentinel.insider_threat_live_windows"
            ecs_doc["sentinel"]["windows_events_analyzed"] = m["windows_events_analyzed"]
            ecs_doc["sentinel"]["channels"] = m["channels"]
            doc_ids.append(m["doc_id"])
        else:
            doc_ids.append(None)
        ecs_docs.append(ecs_doc)

    summary = {
        "mode": args.mode,
        "total_scored": len(ecs_docs),
        "alerts_triggered": alert_count,
        "severity_breakdown": dict(sev_counts),
    }

    if args.dry_run:
        args.dry_run_out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.dry_run_out, "w", encoding="utf-8") as fh:
            for d in ecs_docs:
                fh.write(json.dumps(d) + "\n")
        summary["dry_run_output"] = str(args.dry_run_out)
        print(json.dumps(summary, indent=2))
        return

    auth, ca_path = resolve_es_auth_and_ca(phase1_dir)
    if args.mode != "batch":
        # @timestamp is the event time (can be minutes old when indexed); event.ingested is when Sentinel scored it,
        # so the dashboard's real-time watcher can also pick up late-indexed alerts.
        ingested = datetime.now(timezone.utc).isoformat()
        for d in ecs_docs:
            d.setdefault("event", {})["ingested"] = ingested
    if args.mode == "live-windows":
        es_res = index_live_docs(args.es_url, args.index, ecs_docs, [str(i) for i in doc_ids], auth, ca_path)
    else:
        es_res = bulk_index_docs(args.es_url, args.index, ecs_docs, auth, ca_path, doc_ids=doc_ids)
    summary["elasticsearch"] = es_res
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
