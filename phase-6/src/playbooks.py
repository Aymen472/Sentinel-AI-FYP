"""SOAR-lite for Sentinel-AI (Phase 6): declarative playbooks, auto case creation, read-only enrichment,
and DRY-RUN response recommendations with an audited analyst workflow.

DRY-RUN GUARANTEE (examiner-facing)
- This module only *renders* containment command TEXT for an analyst to review and run by hand.
- There is no code path here that executes anything: no subprocess, no os.system, no shell, no eval/exec,
  no remote calls that change systems. "Approve containment" records an analyst decision in the case
  file; the action stays `executed: false`. tests/test_soar_lite.py asserts this on the source code.
- Values put into command text (IPs, user names) are validated first, so a crafted alert field cannot
  smuggle extra commands into the text an analyst might copy.

Workflow: open -> investigating -> containment_approved (dry-run; analyst + note) -> closed (resolution + note).
Every step is appended to reports/cases_audit.jsonl; cases persist in reports/cases.json (like triage state).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import queue
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

DRY_RUN_ONLY = True  # never changed at runtime; there is no execution path in this module
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
STATUSES = ("open", "investigating", "containment_approved", "closed")
RESOLUTIONS = ("true_positive_contained", "true_positive_no_action", "false_positive", "benign_test", "duplicate")
MAX_ALERTS_PER_CASE = 200
MAX_CASES = 500
MAPPING = {
    "nist_csf": ["RS.MA-01", "RS.MA-02", "RS.AN-03", "RS.MI-01", "RS.MI-02", "RS.CO-02"],
    "iso27001": ["A.5.24", "A.5.25", "A.5.26"],
    "note": "Incident-handling evidence available for review; not part of the Phase 5 score.",
}
_USER_RE = re.compile(r"^[A-Za-z0-9 ._\-\\@]{1,64}$")
_AUDIT_LOCK = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------------------------------ playbooks
def load_playbooks(path: Path) -> Dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("playbooks"), list):
        raise ValueError("playbooks.json must contain a 'playbooks' list")
    for pb in data["playbooks"]:
        for k in ("id", "name", "trigger", "recommended_actions"):
            if k not in pb:
                raise ValueError(f"playbook missing '{k}'")
    return data


def match_playbook(playbooks: Dict[str, Any], ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """First playbook whose trigger matches (source, min severity, threat_type glob, case-insensitive)."""
    sev = SEV_RANK.get(str(ev.get("severity") or "").lower(), 0)
    threat = str(ev.get("threat_type") or "")
    for pb in playbooks.get("playbooks", []):
        t = pb.get("trigger") or {}
        if t.get("source") and t["source"] != ev.get("source"):
            continue
        if sev < SEV_RANK.get(str(t.get("min_severity", "high")).lower(), 3):
            continue
        pats = t.get("threat_types") or ["*"]
        if any(fnmatch.fnmatch(threat.lower(), p.lower()) for p in pats):
            return pb
    return None


def safe_ip(v: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(v)))
    except ValueError:
        return "<invalid-ip>"


def safe_port(v: Any) -> str:
    try:
        p = int(v)
        return str(p) if 0 < p < 65536 else "<invalid-port>"
    except (TypeError, ValueError):
        return "<invalid-port>"


def safe_user(v: Any) -> str:
    s = str(v or "")
    return s if _USER_RE.match(s) else "<invalid-user>"


def render_actions(pb: Dict[str, Any], ev: Dict[str, Any], case_id: str) -> List[Dict[str, Any]]:
    user = safe_user(ev.get("user") or "")
    vals = {"src_ip": safe_ip(ev.get("src_ip")), "dst_ip": safe_ip(ev.get("dst_ip")),
            "dst_port": safe_port(ev.get("dst_port")), "user": user,
            "user_short": user.split("\\")[-1] if user and not user.startswith("<") else user,
            "case_id": case_id}

    def fill(tpl: str) -> str:
        return re.sub(r"\{(\w+)\}", lambda m: vals.get(m.group(1), m.group(0)), tpl or "")

    return [{"id": a["id"], "title": fill(a.get("title", "")), "command_text": fill(a.get("command_template", "")),
             "rollback_text": fill(a.get("rollback_template", "")), "mode": "dry-run", "executed": False,
             "status": "proposed"} for a in pb.get("recommended_actions", [])]


# ------------------------------------------------------------------------------------------ case store
class CaseStore:
    def __init__(self, reports_dir: Path, playbooks: Dict[str, Any]) -> None:
        self.dir = Path(reports_dir)
        self.path = self.dir / "cases.json"
        self.audit_path = self.dir / "cases_audit.jsonl"
        self.playbooks = playbooks
        self.dedupe_minutes = float(playbooks.get("dedupe_window_minutes", 30))
        self._lock = threading.RLock()
        self._cases: Dict[str, Dict[str, Any]] = self._load()
        self._alert_index: Dict[str, str] = {a["id"]: c["id"] for c in self._cases.values() for a in c.get("alerts", [])}

    # -------------------------------------------------------------- persistence
    def _load(self) -> Dict[str, Dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return {c["id"]: c for c in data.get("cases", [])}
        except Exception:
            return {}

    def _save(self) -> None:
        cases = sorted(self._cases.values(), key=lambda c: c["created_utc"])
        if len(cases) > MAX_CASES:  # prune the oldest closed cases only
            closed = [c for c in cases if c["status"] == "closed"]
            for c in closed[: len(cases) - MAX_CASES]:
                self._cases.pop(c["id"], None)
            cases = sorted(self._cases.values(), key=lambda c: c["created_utc"])
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"schema": "sentinel-cases-v1", "cases": cases}, indent=1, default=str), encoding="utf-8")
        os.replace(tmp, self.path)

    def audit(self, **fields: Any) -> None:
        row = {"ts_utc": _now().isoformat()}
        row.update({k: (str(v)[:300] if isinstance(v, str) else v) for k, v in fields.items()})
        self.dir.mkdir(parents=True, exist_ok=True)
        with _AUDIT_LOCK:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, default=str) + "\n")

    # -------------------------------------------------------------- alerts -> cases
    @staticmethod
    def case_key(ev: Dict[str, Any]) -> str:
        return f"{ev.get('source')}|{ev.get('entity')}|{ev.get('threat_type')}"

    def case_for_alert(self, alert_id: str) -> Optional[str]:
        with self._lock:
            return self._alert_index.get(str(alert_id))

    def handle_alert(self, ev: Dict[str, Any], enrich: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
                     now: Optional[datetime] = None) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Create a case or append to the open one for the same key within the dedupe window.
        Returns ('created'|'appended'|'duplicate'|'ignored', case)."""
        if ev.get("type") != "alert":
            return "ignored", None
        pb = match_playbook(self.playbooks, ev)
        if pb is None:
            return "ignored", None
        now = now or _now()
        alert = {k: ev.get(k) for k in ("id", "index", "timestamp", "severity", "risk_score", "title", "headline",
                                         "why", "attack", "tactic", "src_ip", "dst_ip", "dst_port", "user", "test_run")}
        alert["received_utc"] = now.isoformat()
        key = self.case_key(ev)
        with self._lock:
            if str(ev.get("id")) in self._alert_index:
                return "duplicate", self._cases.get(self._alert_index[str(ev.get("id"))])
            cutoff = now - timedelta(minutes=self.dedupe_minutes)
            case = next((c for c in self._cases.values() if c["key"] == key and c["status"] != "closed"
                         and datetime.fromisoformat(c["last_alert_utc"]) >= cutoff), None)
            if case is not None:
                if len(case["alerts"]) < MAX_ALERTS_PER_CASE:
                    case["alerts"].append(alert)
                case["alert_count"] += 1
                case["last_alert_utc"] = now.isoformat()
                case["updated_utc"] = now.isoformat()
                if SEV_RANK.get(str(ev.get("severity")).lower(), 0) > SEV_RANK.get(case["severity"], 0):
                    case["severity"] = str(ev.get("severity")).lower()
                r = ev.get("risk_score")
                if isinstance(r, (int, float)) and r > (case.get("max_risk") or 0):
                    case["max_risk"] = r
                case["test_run"] = case["test_run"] and bool(ev.get("test_run"))
                self._alert_index[str(ev.get("id"))] = case["id"]
                self._save()
                result = "appended"
            else:
                cid = f"CASE-{now:%Y%m%d}-{secrets.token_hex(3).upper()}"
                case = {
                    "id": cid, "status": "open", "key": key, "created_utc": now.isoformat(),
                    "updated_utc": now.isoformat(), "last_alert_utc": now.isoformat(),
                    "source": ev.get("source"), "entity": ev.get("entity"), "threat_type": ev.get("threat_type"),
                    "severity": str(ev.get("severity") or "").lower(), "max_risk": ev.get("risk_score"),
                    "test_run": bool(ev.get("test_run")), "title": ev.get("headline") or ev.get("title"),
                    "playbook": {"id": pb["id"], "name": pb["name"], "steps": pb.get("steps", [])},
                    "alerts": [alert], "alert_count": 1,
                    "enrichment": {"status": "pending"},
                    "recommended_actions": render_actions(pb, ev, cid),
                    "dry_run_notice": "Recommendations are text only. Sentinel-AI never executes containment commands.",
                    "timeline": [{"ts_utc": now.isoformat(), "event": "created", "by": "sentinel-ai",
                                  "note": f"Playbook {pb['id']} matched {ev.get('threat_type')} ({ev.get('severity')})"}],
                    "resolution": None, "mapping": MAPPING,
                }
                self._cases[cid] = case
                self._alert_index[str(ev.get("id"))] = cid
                self._save()
                result = "created"
        self.audit(event=f"case_{result}", case_id=case["id"], alert_id=ev.get("id"), by="sentinel-ai",
                   playbook=pb["id"], key=key)
        if result == "created" and enrich is not None:
            self.set_enrichment(case["id"], enrich, ev)
        return result, case

    def set_enrichment(self, case_id: str, enrich: Callable[[Dict[str, Any]], Dict[str, Any]], ev: Dict[str, Any]) -> None:
        try:
            info = enrich(ev)
            info["status"] = "done"
        except Exception as exc:  # enrichment is best-effort and read-only
            info = {"status": "error", "error": f"{type(exc).__name__}"}
        with self._lock:
            c = self._cases.get(case_id)
            if c is None:
                return
            c["enrichment"] = info
            self._save()

    def attach_why(self, alert_id: str, why: List[Dict[str, Any]]) -> bool:
        with self._lock:
            cid = self._alert_index.get(str(alert_id))
            c = self._cases.get(cid) if cid else None
            if not c or not why:
                return False
            for a in c["alerts"]:
                if a.get("id") == alert_id:
                    a["why"] = why
            if c["enrichment"].get("shap_top") in (None, []):
                c["enrichment"]["shap_top"] = why
            self._save()
            return True

    # -------------------------------------------------------------- analyst workflow
    def transition(self, case_id: str, action: str, analyst: str, note: str = "", action_id: str = "",
                   resolution: str = "", client_ip: str = "") -> Dict[str, Any]:
        action = str(action or "").strip().lower()
        note = str(note or "").strip()[:500]
        with self._lock:
            c = self._cases.get(case_id)
            if c is None:
                raise KeyError(case_id)
            st = c["status"]
            now = _now().isoformat()
            if action == "investigate":
                if st != "open":
                    raise ValueError(f"cannot start investigating a case that is '{st}'")
                c["status"] = "investigating"
                entry = {"ts_utc": now, "event": "investigating", "by": analyst, "note": note}
            elif action == "approve_containment":
                if st not in ("open", "investigating"):
                    raise ValueError(f"cannot approve containment on a case that is '{st}'")
                if len(note) < 10:
                    raise ValueError("a note of at least 10 characters is required to approve containment")
                act = next((a for a in c["recommended_actions"] if a["id"] == action_id), None)
                if act is None:
                    raise ValueError(f"unknown action_id '{action_id}'")
                act.update(status="approved_dry_run", approved_by=analyst, approved_utc=now, approval_note=note,
                           executed=False, mode="dry-run")
                c["status"] = "containment_approved"
                entry = {"ts_utc": now, "event": "containment_approved_dry_run", "by": analyst, "note": note,
                         "action_id": action_id, "executed": False}
            elif action == "close":
                if st == "closed":
                    raise ValueError("case is already closed")
                if resolution not in RESOLUTIONS:
                    raise ValueError(f"resolution must be one of {', '.join(RESOLUTIONS)}")
                if len(note) < 10:
                    raise ValueError("a note of at least 10 characters is required to close a case")
                c["status"] = "closed"
                c["resolution"] = {"code": resolution, "note": note, "by": analyst, "ts_utc": now}
                entry = {"ts_utc": now, "event": "closed", "by": analyst, "note": note, "resolution": resolution}
            else:
                raise ValueError("action must be investigate, approve_containment or close")
            c["timeline"].append(entry)
            c["updated_utc"] = now
            self._save()
        self.audit(event=f"case_{entry['event']}", case_id=case_id, by=analyst, client_ip=client_ip,
                   note=note, action_id=action_id or None, resolution=resolution or None, executed=False)
        return c

    # -------------------------------------------------------------- read
    def get(self, case_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            c = self._cases.get(case_id)
            return json.loads(json.dumps(c, default=str)) if c else None

    def summary(self, limit: int = 100) -> Dict[str, Any]:
        with self._lock:
            cases = sorted(self._cases.values(), key=lambda c: c["updated_utc"], reverse=True)
            counts = {s: sum(1 for c in cases if c["status"] == s) for s in STATUSES}
            return {"open_count": counts["open"] + counts["investigating"] + counts["containment_approved"],
                    "counts": counts, "total": len(cases), "mapping": MAPPING, "dry_run_only": DRY_RUN_ONLY,
                    "cases": json.loads(json.dumps(cases[:limit], default=str))}


# ------------------------------------------------------------------------------------------ runner
class CaseManager:
    """Consumes the real-time alert stream (push + poll, already deduped) and maintains cases."""

    def __init__(self, store: CaseStore, watcher: Any,
                 enrich: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None) -> None:
        self.store = store
        self.enrich = enrich
        self._q = watcher.subscribe(maxsize=5000) if watcher is not None else None
        self.processed = 0
        self.errors = 0
        self._thread: Optional[threading.Thread] = None

    def process(self, ev: Dict[str, Any]) -> None:
        if ev.get("type") == "why":
            self.store.attach_why(str(ev.get("id")), ev.get("why") or [])
        elif ev.get("type") == "alert":
            self.store.handle_alert(ev, self.enrich)
        self.processed += 1

    def _run(self) -> None:
        while True:
            try:
                ev = self._q.get(timeout=5)
            except queue.Empty:
                continue
            try:
                self.process(ev)
            except Exception:
                self.errors += 1

    def start(self) -> "CaseManager":
        if self._q is not None and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="case-manager", daemon=True)
            self._thread.start()
        return self

    def status(self) -> Dict[str, Any]:
        return {"running": bool(self._thread and self._thread.is_alive()), "processed": self.processed,
                "errors": self.errors, "dry_run_only": DRY_RUN_ONLY}
