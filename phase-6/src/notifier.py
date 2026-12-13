"""E-mail notifier, daily digest and heartbeat (dead-man's switch) for the Phase 6 SOC dashboard.

Runs as one background thread started by the dashboard app (NOTIFY_ENABLED, default on). It subscribes to the
AlertWatcher (alert_stream.py) and:

  * groups High/Critical alerts into WINDOW_SECONDS windows (default 5 min). Inside a window alerts are
    de-duplicated on source + threat_type + entity and repeats are counted; one e-mail is sent per window.
  * sends a daily digest at DIGEST_HOUR:00 Asia/Karachi (UTC+5, no DST): alert counts by severity and source for
    the last 24 h, top threats and the current posture score.
  * heartbeat: every HEARTBEAT_SECONDS it records the time in a state file and, if HEALTHCHECKS_PING_URL is set,
    pings it (".../fail" when Elasticsearch or the detection pipeline is unhealthy). At start-up, a gap longer than
    DOWNTIME_ALERT_SECONDS since the last heartbeat produces a "back online, was down X h Y min" e-mail.

Settings come ONLY from the Phase 6 env file (.env.dashboard via docker-compose env_file):
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_APP_PASSWORD, ALERT_EMAIL_TO (comma-separated), optional SMTP_FROM.
If any of the SMTP settings is missing the notifier runs in DRY-RUN: each e-mail is written as an .eml file to
reports/outbox/ instead of being sent. SMTP uses STARTTLS with certificate and hostname verification.
Every notification is appended to reports/notifications_audit.jsonl without secrets (recipients are masked).
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import smtplib
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

PKT = timezone(timedelta(hours=5), "PKT")  # Asia/Karachi has no DST
WINDOW_SECONDS = float(os.environ.get("NOTIFY_WINDOW_SECONDS", "300"))
DIGEST_HOUR = int(os.environ.get("NOTIFY_DIGEST_HOUR", "8"))
HEARTBEAT_SECONDS = float(os.environ.get("HEARTBEAT_SECONDS", "300"))
DOWNTIME_ALERT_SECONDS = float(os.environ.get("DOWNTIME_ALERT_SECONDS", "600"))
NOTIFY_SEVERITIES = {s.strip().lower() for s in os.environ.get("NOTIFY_SEVERITIES", "high,critical").split(",")
                     if s.strip()}
SMTP_KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_APP_PASSWORD", "ALERT_EMAIL_TO")


# ====================================================================== pure helpers (unit-tested)
def mask_email(addr: str) -> str:
    addr = addr.strip()
    if "@" not in addr:
        return "***"
    local, dom = addr.split("@", 1)
    return (local[:1] + "***@" + dom) if local else ("***@" + dom)


def smtp_settings(env: Optional[Dict[str, str]] = None) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """(settings, missing_keys). settings is None when anything required is missing -> dry-run."""
    env = dict(os.environ if env is None else env)
    missing = [k for k in SMTP_KEYS if not str(env.get(k, "")).strip()]
    if missing:
        return None, missing
    to = [a.strip() for a in env["ALERT_EMAIL_TO"].split(",") if a.strip()]
    try:
        port = int(env["SMTP_PORT"])
    except ValueError:
        return None, ["SMTP_PORT"]
    return {"host": env["SMTP_HOST"].strip(), "port": port, "user": env["SMTP_USER"].strip(),
            "password": env["SMTP_APP_PASSWORD"], "to": to,
            "from": (env.get("SMTP_FROM") or env["SMTP_USER"]).strip()}, []


def dedupe_key(ev: Dict[str, Any]) -> str:
    return f"{ev.get('source', '?')}|{ev.get('threat_type', '?')}|{ev.get('entity', '?')}"


def group_alerts(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse alerts with the same source+threat_type+entity; count repeats. Highest severity/risk first."""
    groups: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        if ev.get("type", "alert") != "alert":
            continue
        k = dedupe_key(ev)
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"key": k, "source": ev.get("source"), "threat_type": ev.get("threat_type"),
                             "entity": ev.get("entity"), "count": 0, "severity": ev.get("severity"),
                             "max_risk": None, "first": ev.get("timestamp"), "last": ev.get("timestamp"),
                             "test_run": True, "example_title": ev.get("title"), "why": ev.get("why") or [],
                             "alert_ids": [], "case_ids": []}
        g["count"] += 1
        if _sev_rank(ev.get("severity")) < _sev_rank(g["severity"]):
            g["severity"] = ev.get("severity")
        r = ev.get("risk_score")
        if isinstance(r, (int, float)) and (g["max_risk"] is None or r > g["max_risk"]):
            g["max_risk"] = r
        ts = ev.get("timestamp")
        if ts and (g["first"] is None or str(ts) < str(g["first"])):
            g["first"] = ts
        if ts and (g["last"] is None or str(ts) > str(g["last"])):
            g["last"] = ts
        g["test_run"] = g["test_run"] and bool(ev.get("test_run"))
        if not g["why"] and ev.get("why"):
            g["why"] = ev.get("why")
        if len(g["alert_ids"]) < 20:
            g["alert_ids"].append(ev.get("id"))
        if ev.get("case_id") and ev["case_id"] not in g.setdefault("case_ids", []):
            g["case_ids"].append(ev["case_id"])
    return sorted(groups.values(), key=lambda g: (_sev_rank(g["severity"]), -(g["max_risk"] or 0), -g["count"]))


def _sev_rank(sev: Any) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(str(sev or "").lower(), 4)


def build_window_email(groups: List[Dict[str, Any]], window_start: datetime, window_end: datetime,
                       dashboard_url: str = "https://soc.sentinel.lab") -> Tuple[str, str]:
    total = sum(g["count"] for g in groups)
    worst = groups[0]["severity"].upper() if groups else "INFO"
    tests = all(g["test_run"] for g in groups) if groups else False
    subject = (f"[Sentinel-AI] {worst}: {total} alert{'s' if total != 1 else ''} in {len(groups)} group"
               f"{'s' if len(groups) != 1 else ''} ({window_start.astimezone(PKT):%H:%M}-"
               f"{window_end.astimezone(PKT):%H:%M} PKT){' [TEST DATA]' if tests else ''}")
    lines = [f"Sentinel-AI SOC alert summary",
             f"Window: {window_start.astimezone(PKT):%Y-%m-%d %H:%M:%S} - {window_end.astimezone(PKT):%H:%M:%S} PKT",
             f"Alerts: {total} (grouped by source + threat type + entity)", ""]
    for i, g in enumerate(groups, 1):
        lines.append(f"{i}. [{str(g['severity']).upper()}] {g['source']} - {g['threat_type']} - {g['entity']}"
                     f"  x{g['count']}  max risk {g['max_risk']}{'  (test/replay data)' if g['test_run'] else ''}")
        lines.append(f"   first {g['first']}  last {g['last']}")
        if g.get("case_ids"):
            lines.append("   case: " + ", ".join(g["case_ids"]) + "  (open it in the dashboard Cases tab)")
        if g.get("why"):
            lines.append("   why (SHAP): " + ", ".join(
                f"{w.get('feature')} {float(w.get('contribution') or 0):+.3f}" for w in g["why"]))
    lines += ["", f"Open the SOC dashboard: {dashboard_url}",
              "Scores are uncalibrated prototype triage values; verify before acting."]
    return subject, "\n".join(lines)


def build_digest(counts: Dict[str, Any], posture: Dict[str, Any], day: datetime) -> Tuple[str, str]:
    """counts = {"by_severity": {...}, "by_source": {...}, "top_threats": [(name, n), ...], "total": n}"""
    total = counts.get("total", 0)
    subject = f"[Sentinel-AI] Daily SOC digest {day.astimezone(PKT):%Y-%m-%d}: {total} alerts in last 24 h"
    lines = [f"Sentinel-AI daily digest - {day.astimezone(PKT):%Y-%m-%d %H:%M} PKT", "",
             f"Alerts in the last 24 h: {total}"]
    for title, key in (("By severity", "by_severity"), ("By source", "by_source")):
        d = counts.get(key) or {}
        lines.append(f"{title}: " + (", ".join(f"{k} {v}" for k, v in sorted(d.items(), key=lambda kv: -kv[1]))
                                     or "none"))
    tt = counts.get("top_threats") or []
    lines.append("Top threats: " + (", ".join(f"{n} ({c})" for n, c in tt) or "none"))
    if posture:
        lines += ["", f"Security posture: {posture.get('score')} / 100, grade {posture.get('grade')}, "
                      f"risk {posture.get('risk_level')}"]
        if posture.get("operational_health") is not None:
            lines.append(f"Operational health: {posture.get('operational_health')} / 100")
    errs = counts.get("errors") or []
    if errs:
        lines += ["", "Data gaps: " + "; ".join(errs)]
    lines += ["", "Counts include test/replay data where present."]
    return subject, "\n".join(lines)


def downtime_gap(last_heartbeat_iso: Optional[str], now: datetime,
                 threshold_s: float = DOWNTIME_ALERT_SECONDS) -> Optional[timedelta]:
    """Return the gap if it is longer than the threshold (the system was down), else None."""
    if not last_heartbeat_iso:
        return None
    try:
        last = datetime.fromisoformat(str(last_heartbeat_iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    gap = now - last
    return gap if gap.total_seconds() > threshold_s else None


def fmt_gap(gap: timedelta) -> str:
    mins = int(gap.total_seconds() // 60)
    return f"{mins // 60} h {mins % 60} min"


def digest_due(now: datetime, last_digest_date: Optional[str], hour: int = DIGEST_HOUR) -> bool:
    local = now.astimezone(PKT)
    return local.hour >= hour and last_digest_date != local.strftime("%Y-%m-%d")


def make_message(subject: str, body: str, sender: str, to: List[str]) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=False, usegmt=True)
    msg["Message-ID"] = make_msgid(domain="sentinel.lab")
    msg["X-Sentinel-AI"] = "soc-notifier"
    msg.set_content(body)
    return msg


def write_outbox(outbox: Path, msg: EmailMessage, kind: str, now: Optional[datetime] = None) -> Path:
    outbox.mkdir(parents=True, exist_ok=True)
    now = now or datetime.now(timezone.utc)
    digest = hashlib.sha256(str(msg["Message-ID"]).encode()).hexdigest()[:8]
    path = outbox / f"{now:%Y%m%dT%H%M%SZ}_{kind}_{digest}.eml"
    path.write_bytes(bytes(msg))
    return path


# ====================================================================== runtime
class Notifier:
    def __init__(self, reports_dir: Path, watcher=None,
                 counts_fn: Optional[Callable[[], Dict[str, Any]]] = None,
                 posture_fn: Optional[Callable[[], Dict[str, Any]]] = None,
                 health_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
                 env: Optional[Dict[str, str]] = None) -> None:
        self.reports_dir = Path(reports_dir)
        self.outbox = self.reports_dir / "outbox"
        self.audit_path = self.reports_dir / "notifications_audit.jsonl"
        self.state_path = self.reports_dir / "notifier_state.json"
        self.watcher = watcher
        self.counts_fn = counts_fn
        self.posture_fn = posture_fn
        self.health_fn = health_fn
        self.env = dict(os.environ if env is None else env)
        self.settings, self.missing = smtp_settings(self.env)
        self.mode = "smtp" if self.settings else "dry-run"
        self.ping_url = str(self.env.get("HEALTHCHECKS_PING_URL", "")).strip().rstrip("/")
        self.dashboard_url = str(self.env.get("SOC_DASHBOARD_URL", "https://soc.sentinel.lab"))
        self._q = watcher.subscribe(maxsize=5000) if watcher is not None else None
        self._buffer: List[Dict[str, Any]] = []
        self._window_start: Optional[datetime] = None
        self._lock = threading.Lock()
        self.sent = 0
        self.failed = 0
        self.last_heartbeat_utc: Optional[str] = None
        self.last_ping_result: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self.case_lookup: Optional[Callable[[str], Optional[str]]] = None  # alert id -> case id (SOAR-lite)

    # ------------------------------------------------------------------ state + audit
    def _load_state(self) -> Dict[str, Any]:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_state(self, **kw: Any) -> None:
        st = self._load_state()
        st.update(kw)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def _audit(self, **rec: Any) -> None:
        rec = {"time_utc": datetime.now(timezone.utc).isoformat(), "mode": self.mode, **rec}
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")

    # ------------------------------------------------------------------ delivery
    def deliver(self, kind: str, subject: str, body: str, alert_count: int = 0) -> Dict[str, Any]:
        to = self.settings["to"] if self.settings else [a.strip() for a in
                                                        str(self.env.get("ALERT_EMAIL_TO", "")).split(",")
                                                        if a.strip()] or ["soc-analyst@sentinel.lab"]
        sender = self.settings["from"] if self.settings else "sentinel-ai@sentinel.lab"
        msg = make_message(subject, body, sender, to)
        rec: Dict[str, Any] = {"kind": kind, "subject": subject, "alert_count": alert_count,
                               "to": [mask_email(a) for a in to]}
        try:
            if self.settings:
                ctx = ssl.create_default_context()  # certificate + hostname verification
                with smtplib.SMTP(self.settings["host"], self.settings["port"], timeout=30) as s:
                    s.ehlo()
                    s.starttls(context=ctx)
                    s.ehlo()
                    s.login(self.settings["user"], self.settings["password"])
                    s.send_message(msg)
                rec["result"] = "sent"
            else:
                path = write_outbox(self.outbox, msg, kind)
                rec.update(result="written_to_outbox", file=path.name, missing_settings=self.missing)
            with self._lock:
                self.sent += 1
        except Exception as exc:
            rec.update(result="failed", error=f"{type(exc).__name__}: {exc}"[:300])
            with self._lock:
                self.failed += 1
        self._audit(**rec)
        return rec

    # ------------------------------------------------------------------ alert windows
    def _drain(self, now: datetime) -> None:
        if self._q is None:
            return
        while True:
            try:
                ev = self._q.get_nowait()
            except queue.Empty:
                break
            if ev.get("type") == "why":  # async SHAP explanation landed: attach it to the buffered alert
                for b in self._buffer:
                    if b.get("id") == ev.get("id") and ev.get("why"):
                        b["why"] = ev["why"]
                continue
            if ev.get("type") != "alert" or str(ev.get("severity")).lower() not in NOTIFY_SEVERITIES:
                continue
            if self._window_start is None:
                self._window_start = now
            self._buffer.append(ev)

    def flush_window(self, now: Optional[datetime] = None, force: bool = False) -> Optional[Dict[str, Any]]:
        now = now or datetime.now(timezone.utc)
        if not self._buffer or self._window_start is None:
            return None
        if not force and (now - self._window_start).total_seconds() < WINDOW_SECONDS:
            return None
        if self.case_lookup is not None:  # SOAR-lite: name the case each alert was filed under
            for ev in self._buffer:
                try:
                    ev["case_id"] = self.case_lookup(str(ev.get("id")))
                except Exception:
                    pass
        groups = group_alerts(self._buffer)
        subject, body = build_window_email(groups, self._window_start, now, self.dashboard_url)
        rec = self.deliver("alerts", subject, body, alert_count=len(self._buffer))
        rec["groups"] = len(groups)
        self._buffer, self._window_start = [], None
        return rec

    # ------------------------------------------------------------------ digest
    def maybe_digest(self, now: datetime) -> Optional[Dict[str, Any]]:
        st = self._load_state()
        if not digest_due(now, st.get("last_digest_date")):
            return None
        counts = self.counts_fn() if self.counts_fn else {}
        posture = self.posture_fn() if self.posture_fn else {}
        subject, body = build_digest(counts, posture, now)
        rec = self.deliver("digest", subject, body, alert_count=int(counts.get("total", 0) or 0))
        self._save_state(last_digest_date=now.astimezone(PKT).strftime("%Y-%m-%d"))
        return rec

    # ------------------------------------------------------------------ heartbeat
    def startup_check(self, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
        now = now or datetime.now(timezone.utc)
        last = self._load_state().get("last_heartbeat_utc")
        gap = downtime_gap(last, now)
        rec = None
        if gap is not None:
            subject = f"[Sentinel-AI] Back online - SOC monitoring was down {fmt_gap(gap)}"
            body = (f"Sentinel-AI SOC monitoring is running again.\n\n"
                    f"Last heartbeat before the outage: {last}\n"
                    f"Back online at: {now.isoformat()}\n"
                    f"Down for about: {fmt_gap(gap)}\n\n"
                    "Alerts raised while the dashboard was down are in Elasticsearch/Kibana; "
                    "check them on the SOC dashboard.")
            rec = self.deliver("back_online", subject, body)
        self.heartbeat(now)
        return rec

    def heartbeat(self, now: Optional[datetime] = None) -> None:
        now = now or datetime.now(timezone.utc)
        ok, why = (self.health_fn() if self.health_fn else (True, "ok"))
        self._save_state(last_heartbeat_utc=now.isoformat(), last_health_ok=ok, last_health_detail=why)
        self.last_heartbeat_utc = now.isoformat()
        if self.ping_url:
            url = self.ping_url if ok else self.ping_url + "/fail"
            try:
                r = requests.post(url, data=why.encode("utf-8")[:1000], timeout=10)
                self.last_ping_result = f"{'ok' if ok else 'fail'} HTTP {r.status_code}"
            except Exception as exc:
                self.last_ping_result = f"error {type(exc).__name__}"

    # ------------------------------------------------------------------ loop
    def _run(self) -> None:
        try:
            self.startup_check()
        except Exception as exc:
            self._audit(kind="startup_check", result="failed", error=str(exc)[:300])
        next_beat = time.monotonic() + HEARTBEAT_SECONDS
        while True:
            now = datetime.now(timezone.utc)
            try:
                self._drain(now)
                self.flush_window(now)
                self.maybe_digest(now)
                if time.monotonic() >= next_beat:
                    self.heartbeat(now)
                    next_beat = time.monotonic() + HEARTBEAT_SECONDS
            except Exception as exc:  # keep the notifier alive
                self._audit(kind="loop", result="error", error=f"{type(exc).__name__}: {exc}"[:300])
            time.sleep(1.0)

    def start(self) -> "Notifier":
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="notifier", daemon=True)
            self._thread.start()
        return self

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {"running": bool(self._thread and self._thread.is_alive()), "mode": self.mode,
                    "missing_settings": self.missing, "window_seconds": WINDOW_SECONDS,
                    "buffered_alerts": len(self._buffer), "sent": self.sent, "failed": self.failed,
                    "digest_hour_pkt": DIGEST_HOUR, "heartbeat_seconds": HEARTBEAT_SECONDS,
                    "healthchecks_configured": bool(self.ping_url), "last_heartbeat_utc": self.last_heartbeat_utc,
                    "last_ping_result": self.last_ping_result}


__all__ = ["Notifier", "group_alerts", "build_window_email", "build_digest", "downtime_gap", "digest_due",
           "smtp_settings", "mask_email", "write_outbox", "make_message", "fmt_gap", "dedupe_key", "PKT"]
