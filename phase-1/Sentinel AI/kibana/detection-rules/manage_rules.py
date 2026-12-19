"""Preview, create and export the Sentinel-AI Kibana detection rules.

  python manage_rules.py preview [days]   run r11-r15 over past data; writes no real alerts
  python manage_rules.py apply            create or update r11-r15 in Kibana
  python manage_rules.py export           save every sentinel-ai rule to sentinel_ai_rules.ndjson

Reads the elastic password from phase-1 .env and never prints it. TLS is always verified.
"""
import base64
import copy
import datetime as dt
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rule_definitions import RULES

HERE = Path(__file__).resolve().parent
P1 = HERE.parents[1]
KIBANA, ES = "https://127.0.0.1:5601", "https://127.0.0.1:9200"
EXPORT = HERE / "sentinel_ai_rules.ndjson"
PREVIEW_INDEX = ".preview.alerts-security.alerts-default"


def _auth():
    for line in (P1 / ".env").read_text(encoding="utf-8-sig").splitlines():
        if line.startswith("ELASTIC_PASSWORD="):
            secret = line.split("=", 1)[1].strip().strip("\"'")
            return "Basic " + base64.b64encode(f"elastic:{secret}".encode()).decode()
    raise SystemExit("ELASTIC_PASSWORD not found in .env")


AUTH = _auth()
TLS = ssl.create_default_context(cafile=str(P1 / "elasticsearch/config/certs/logstash/elasticsearch-ca.pem"))


def call(base, method, path, body=None):
    """Return (status, text)."""
    req = urllib.request.Request(
        base + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": AUTH, "Content-Type": "application/json", "kbn-xsrf": "true"})
    if base == KIBANA:
        req.add_header("elastic-api-version", "2023-10-31")
    try:
        with urllib.request.urlopen(req, context=TLS, timeout=90) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def preview(rule, lookback, index=None):
    """Run a rule once over past data. Returns (problems, alerts)."""
    body = copy.deepcopy(rule)
    body.pop("enabled")
    body.update({"from": f"now-{lookback}", "interval": "1h", "invocationCount": 1,
                 "timeframeEnd": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")})
    if index:
        body["index"] = [index]
    status, text = call(KIBANA, "POST", "/api/detection_engine/rules/preview", body)
    result = json.loads(text)
    if status != 200 or not result.get("previewId"):
        return [text[:600]], []
    problems = [m for log in result.get("logs", []) for m in log.get("errors", []) + log.get("warnings", [])]
    call(ES, "POST", f"/{PREVIEW_INDEX}/_refresh")
    _, text = call(ES, "POST", f"/{PREVIEW_INDEX}/_search",
                   {"size": 100, "query": {"term": {"kibana.alert.rule.uuid": result["previewId"]}}})
    return problems, [h["_source"] for h in json.loads(text).get("hits", {}).get("hits", [])]


def describe(alert):
    data = (alert.get("winlog") or {}).get("event_data") or {}
    keys = ("NewProcessName", "CommandLine", "ServiceName", "TargetUserName", "LogonType", "SubcategoryId")
    parts = [str(data.get(k) or alert.get("winlog.event_data." + k) or "")[:110] for k in keys]
    return " | ".join([str(alert.get("kibana.alert.original_time")), str(alert.get("local_hour", ""))] + [p for p in parts if p])


def cmd_preview(days):
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda r: preview(r, f"{days}d"), RULES))
    for rule, (problems, alerts) in zip(RULES, results):
        print(f"\n## {rule['rule_id']}: {len(alerts)} matches in {days} days; problems: {problems or 'none'}")
        for alert in alerts[:20]:
            print("  ", describe(alert))


def _ensure_scheduled(rule_uuid):
    """After a 503 Kibana can save a rule as enabled but with no task, so it never runs. Re-enable it then."""
    def task():
        return json.loads(call(KIBANA, "GET", f"/api/alerting/rule/{rule_uuid}")[1]).get("scheduled_task_id")

    if not task():
        call(KIBANA, "POST", f"/api/alerting/rule/{rule_uuid}/_disable", {})
        call(KIBANA, "POST", f"/api/alerting/rule/{rule_uuid}/_enable")
    return bool(task())


def cmd_apply():
    for rule in RULES:
        for attempt in range(4):  # a busy cluster can answer 503; look again before retrying, so no duplicates
            status, _ = call(KIBANA, "GET", f"/api/detection_engine/rules?rule_id={rule['rule_id']}")
            method = {200: "PUT", 404: "POST"}.get(status)
            if method:
                status, text = call(KIBANA, method, "/api/detection_engine/rules", rule)
                print(method, status, rule["rule_id"], "" if status == 200 else text[:300], flush=True)
                if status == 200 and _ensure_scheduled(json.loads(text)["id"]):
                    break
            time.sleep(5)
        else:
            raise SystemExit(f"could not apply {rule['rule_id']}")


def cmd_export():
    _, text = call(KIBANA, "GET", "/api/detection_engine/rules/_find?per_page=200")
    ids = [{"rule_id": r["rule_id"]} for r in json.loads(text)["data"] if r["name"].startswith("Sentinel-AI")]
    status, text = call(KIBANA, "POST", "/api/detection_engine/rules/_export", {"objects": ids})
    if status != 200:
        raise SystemExit(text[:600])
    lines = [json.loads(x) for x in text.splitlines() if x.strip()]
    for item in lines:  # no account names in the public repo
        item.pop("created_by", None)
        item.pop("updated_by", None)
    EXPORT.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8")
    print(f"exported {sum('rule_id' in x for x in lines)} rules to {EXPORT.name}")


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action == "preview":
        cmd_preview(int(sys.argv[2]) if len(sys.argv) > 2 else 30)
    elif action == "apply":
        cmd_apply()
    elif action == "export":
        cmd_export()
    else:
        raise SystemExit(__doc__)
