"""Database access monitoring: reads the PostgreSQL JSON log, stores every access event and raises alerts.

Each run (started by hand, no scheduled task) reads only what was added to the log since the last run and writes to
  sentinel-db-access-YYYY.MM.dd   one document per login, query, refused query or rejected login
  sentinel-db-alerts              one document per user + rule + hour (a repeat updates it, it is not added again)
Alerts have their own index because this database is a demo: its test activity must not lower the security score
of the real computers. All values inside a query are replaced with ? before anything is stored.

Limits: the row count is the number of rows RETURNED. A count(*) returns 1 row. A plain "COPY table TO" (also used
by pg_dump) has no row count, so it is reported as a table export. Someone with superuser rights on the database can
turn logging off; the log_settings rule reports the command that does it, not what follows.

Usage:  phase-4\\.venv-phase4\\Scripts\\python.exe db-monitor\\db_monitor.py [--dry-run]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
P1 = HERE.parent / "phase-1" / "Sentinel AI"
CA = P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
LOGS, STATE = HERE / "logs", HERE / "state" / "state.json"
ES = "https://127.0.0.1:9200"
KEEP_LOG_DAYS = 7
MAX_READ = 8 * 1024 * 1024  # per file and run; the rest is read by the next run

ATTACK = {
    "bulk_read": ("T1213", "Data from Information Repositories", "Collection"),
    "table_export": ("T1213", "Data from Information Repositories", "Collection"),
    "odd_hours": ("T1078", "Valid Accounts", "Initial Access"),
    "failed_logins": ("T1110", "Brute Force", "Credential Access"),
    "denied_access": ("T1213", "Data from Information Repositories", "Collection"),
    "permission_change": ("T1098", "Account Manipulation", "Persistence"),
    "log_settings": ("T1562", "Impair Defenses", "Defense Evasion"),
}
ADVICE = {
    "bulk_read": "Ask the user why so many records were needed. If there is no reason, lock the account and keep the log.",
    "table_export": "Find the exported file and who has it. Lock the account until the export is explained.",
    "odd_hours": "Confirm with the user that they were working at this time.",
    "failed_logins": "Check where the attempts came from and change the password if one of them succeeded.",
    "denied_access": "Ask why the user tried to open data they have no right to.",
    "permission_change": "Confirm the change was approved. Undo it if it was not.",
    "log_settings": "Turn logging back on at once and review what this account did before and after.",
}


def mask(sql: str) -> str:
    """Remove the values (names, CNIC numbers, passwords) from a query. Unclosed quotes hide the rest."""
    s = re.sub(r"\$(\w*)\$.*?(\$\1\$|$)", "?", sql, flags=re.S)
    s = re.sub(r"'(?:[^']|'')*('|$)", "?", s, flags=re.S)
    s = re.sub(r"--[^\n]*|/\*.*?(\*/|$)", " ", s, flags=re.S)
    s = re.sub(r"(?<![\w$])\d+(?:\.\d+)?", "?", s)
    return " ".join(s.split())[:500]


def tables_in(sql: str, protected: List[str]) -> List[str]:
    return [t for t in protected if re.search(rf"\b{re.escape(t)}\b", sql, re.I)]


def parse(line: str, protected: List[str]) -> Optional[Dict[str, Any]]:
    """One log line -> one event, or None when the line is not about access."""
    try:
        r = json.loads(line)
        ts = datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S.%f %Z").replace(tzinfo=timezone.utc)
    except (ValueError, KeyError, TypeError):
        return None
    msg, user = str(r.get("message") or ""), r.get("user")
    ev: Dict[str, Any] = {"ts": ts, "user": user, "db": r.get("dbname"), "ip": r.get("remote_host"),
                          "app": r.get("application_name"), "session": r.get("session_id"), "line": r.get("line_num"),
                          "sql": "", "tables": [], "rows": None, "outcome": "success"}
    m = re.match(r"duration: [\d.]+ ms\s+plan:\s*(\{.*)", msg, re.S)
    if m:  # auto_explain: the query with the real number of returned rows
        try:
            plan = json.loads(m.group(1))
        except ValueError:
            return None
        sql, top = str(plan.get("Query Text") or ""), plan.get("Plan") or {}
        ev.update(kind="query", sql=mask(sql), tables=tables_in(mask(sql), protected),
                  rows=int(float(top.get("Actual Rows") or 0) * float(top.get("Actual Loops") or 1)))
        return ev
    m = re.match(r"(?:statement|execute [^:]*): (.*)", msg, re.S)
    if m:
        sql = mask(m.group(1))
        ev.update(kind="statement", sql=sql, tables=tables_in(sql, protected))
        return ev
    if msg.startswith("connection authorized"):
        return {**ev, "kind": "login"}
    code = str(r.get("state_code") or "")
    if r.get("error_severity") in ("ERROR", "FATAL"):
        if code in ("28P01", "28000"):
            return {**ev, "kind": "login", "outcome": "failure"}
        if code == "42501":
            sql = mask(str(r.get("statement") or ""))
            # The refusal names the table itself, also when it was reached through a view.
            return {**ev, "kind": "denied", "outcome": "failure", "sql": sql, "tables": tables_in(sql + " " + msg, protected)}
    return None


def local(ts: datetime, cfg: Dict[str, Any]) -> datetime:
    return ts + timedelta(hours=float(cfg.get("timezone_offset_hours", 0)))


def detect(events: List[Dict[str, Any]], recent: List[Dict[str, Any]], cfg: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """New events + the remembered ones -> findings and the list to remember. Pure function."""
    rules, found = cfg["rules"], {}
    window = {"bulk_read": rules["bulk_read"]["minutes"], "failed_logins": rules["failed_logins"]["minutes"],
              "denied_access": rules["denied_access"]["minutes"]}
    recent = list(recent)

    def add(rule: str, ev: Dict[str, Any], reason: str, amount: int = 1) -> None:
        if rules[rule]["enabled"]:
            key = (rule, ev["user"], ev["ts"].strftime("%Y%m%d%H"))
            old = found.get(key)
            if old is None or amount >= old["amount"]:
                found[key] = {"rule": rule, "event": ev, "reason": reason, "amount": amount}

    def total(rule: str, ev: Dict[str, Any], amount: int) -> int:
        recent.append({"rule": rule, "user": ev["user"], "ts": ev["ts"].timestamp(), "n": amount})
        since = ev["ts"].timestamp() - window[rule] * 60
        return sum(x["n"] for x in recent if x["rule"] == rule and x["user"] == ev["user"] and since <= x["ts"] <= ev["ts"].timestamp())

    for ev in sorted(events, key=lambda e: (e["ts"], e["line"] or 0)):
        if ev["user"] in cfg["ignored_accounts"]:
            continue
        sql = ev["sql"]
        if ev["kind"] == "query" and ev["tables"]:
            n, limit = total("bulk_read", ev, ev["rows"]), rules["bulk_read"]
            if n >= limit["rows"]:
                add("bulk_read", ev, f"{n} protected records read in {limit['minutes']} minutes (limit {limit['rows']})", n)
            t, odd = local(ev["ts"], cfg), rules["odd_hours"]
            if ev["user"] not in cfg["service_accounts"] and (
                    not odd["from_hour"] <= t.hour < odd["to_hour"] or t.weekday() in odd["weekend_days"]):
                add("odd_hours", ev, f"Protected data opened outside working hours ({t:%A %H:%M})")
        elif ev["kind"] == "statement":
            if ev["tables"] and re.search(r"\bCOPY\b.*\bTO\b", sql, re.I):
                add("table_export", ev, "Protected table copied out of the database")
            if re.search(r"\b(GRANT|REVOKE|(CREATE|ALTER|DROP)\s+(ROLE|USER|GROUP))\b", sql, re.I):
                add("permission_change", ev, "Accounts or access rights changed")
            if re.search(r"\b(ALTER\s+SYSTEM|SET\s|RESET\s|set_config).*(auto_explain|\blog_|logging_collector)", sql, re.I):
                add("log_settings", ev, "Database log settings changed")
        elif ev["kind"] == "login" and ev["outcome"] == "failure":
            n, limit = total("failed_logins", ev, 1), rules["failed_logins"]
            if n >= limit["count"]:
                add("failed_logins", ev, f"{n} rejected logins in {limit['minutes']} minutes", n)
        elif ev["kind"] == "denied" and ev["tables"]:
            n, limit = total("denied_access", ev, 1), rules["denied_access"]
            if n >= limit["count"]:
                add("denied_access", ev, f"{n} refused attempts to open protected data in {limit['minutes']} minutes", n)
    if recent:
        cut = max(x["ts"] for x in recent) - 60 * max(window.values())
        recent = [x for x in recent if x["ts"] >= cut]
    return list(found.values()), recent


def _base(ev: Dict[str, Any]) -> Dict[str, Any]:
    return {"@timestamp": ev["ts"].isoformat(), "user": {"name": ev["user"]}, "source": {"ip": ev["ip"]} if ev["ip"] and ev["ip"] != "[local]" else {},
            "database": {"name": ev["db"], "tables": ev["tables"], "rows": ev["rows"], "statement": ev["sql"], "application": ev["app"]}}


def access_doc(ev: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    d = _base(ev)
    d["event"] = {"category": "database", "dataset": "sentinel.database_access", "action": ev["kind"], "outcome": ev["outcome"]}
    _id = hashlib.sha256(f"{ev['session']}|{ev['line']}|{ev['ts'].isoformat()}".encode()).hexdigest()[:24]
    return f"sentinel-db-access-{ev['ts']:%Y.%m.%d}", _id, d


def alert_doc(f: Dict[str, Any], cfg: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    ev, rule = f["event"], f["rule"]
    tid, tname, tactic = ATTACK[rule]
    d = _base(ev)
    d["event"] = {"category": "intrusion_detection", "dataset": "sentinel.database_demo", "kind": "alert", "action": rule,
                  "ingested": datetime.now(timezone.utc).isoformat()}
    d["sentinel"] = {"module": "db-monitor", "schema": "db-alert-1", "alert": True, "severity": cfg["rules"][rule]["severity"],
                     "risk_score": cfg["rules"][rule]["risk"], "threat_type": rule, "detection": "rule", "reasons": [f["reason"]],
                     "amount": f["amount"], "recommended_action": ADVICE[rule], "demo_database": True}
    d["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": [tid], "name": [tname]}, "tactic": {"name": [tactic]}}
    return "sentinel-db-alerts", f"db-{rule}-{ev['user']}-{ev['ts']:%Y%m%d%H}", d


def read_new(offsets: Dict[str, int]) -> Tuple[List[str], Dict[str, int]]:
    lines, new = [], {}
    for p in sorted(LOGS.glob("*.json")):
        start = offsets.get(p.name, 0)
        if p.stat().st_size < start:  # the file was replaced
            start = 0
        with p.open("rb") as fh:
            fh.seek(start)
            data = fh.read(MAX_READ)
        end = data.rfind(b"\n") + 1  # a half-written last line waits for the next run
        lines += data[:end].decode("utf-8", "replace").splitlines()
        new[p.name] = start + end
    return lines, new


def env(path: Path) -> Dict[str, str]:
    rows = (l.split("=", 1) for l in path.read_text(encoding="utf-8").splitlines() if "=" in l and not l.startswith("#"))
    return {k.strip(): v.strip().strip("\"'") for k, v in rows}


def send(docs: List[Tuple[str, str, Dict[str, Any]]]) -> None:
    import requests
    e = env(P1 / ".env")
    auth = (e["SENTINEL_DB_ES_USER"], e["SENTINEL_DB_ES_PASSWORD"])
    for i in range(0, len(docs), 500):
        body = "".join(json.dumps({"index": {"_index": x, "_id": n}}) + "\n" + json.dumps(d) + "\n" for x, n, d in docs[i:i + 500])
        r = requests.post(f"{ES}/_bulk", data=body.encode(), headers={"Content-Type": "application/x-ndjson"}, auth=auth, verify=str(CA), timeout=90)  # creating a new day's index can be slow
        r.raise_for_status()
        if r.json().get("errors"):
            raise RuntimeError("Elasticsearch refused: " + str([v["index"]["error"] for v in r.json()["items"] if "error" in v["index"]][:2])[:400])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="show the findings, store nothing, remember nothing")
    a = ap.parse_args()
    cfg = json.loads((HERE / "rules.json").read_text(encoding="utf-8"))
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {"offsets": {}, "recent": []}
    lines, offsets = read_new(state["offsets"])
    events = [e for e in (parse(l, cfg["protected_tables"]) for l in lines) if e and e["user"]]
    found, recent = detect(events, state["recent"], cfg)
    if sys.stdout:
        print(json.dumps({"events": len(events), "alerts": [{"rule": f["rule"], "user": f["event"]["user"], "reason": f["reason"]} for f in found]}, indent=1))
    if a.dry_run:
        return 0
    if events:
        try:
            send([access_doc(e) for e in events] + [alert_doc(f, cfg) for f in found])
        except (OSError, RuntimeError) as exc:  # requests' errors are OSErrors
            print(f"Not stored ({type(exc).__name__}). Nothing is lost: the next run reads the same log lines again.", file=sys.stderr)
            return 1
    # Saved only after Elasticsearch accepted everything, so a failed run is repeated. Fixed ids prevent doubles.
    STATE.parent.mkdir(exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"offsets": offsets, "recent": recent, "last_run_utc": datetime.now(timezone.utc).isoformat()}), encoding="utf-8")
    os.replace(tmp, STATE)
    old = datetime.now().timestamp() - KEEP_LOG_DAYS * 86400
    for p in [*LOGS.glob("db-*.json"), *LOGS.glob("db-*.log")]:
        if p.stat().st_mtime < old:
            p.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
