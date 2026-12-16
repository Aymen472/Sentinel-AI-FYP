"""Evidence-based evaluation of CONFIRMED policy rules (Sentinel-AI Policy Compliance Module).

For each confirmed/edited rule, read real evidence READ-ONLY and return one of:
  Pass | Fail | Not evidenced | Manual
with the evidence text and where it came from. Nothing is invented: if no source exists, or the source
is unreadable/stale, the result is "Not evidenced". Proposed and rejected rules are never evaluated.

Evidence sources (all read-only):
- Windows host snapshot  policy-module/data/windows_policy.json  (scripts/collect_windows_policy.ps1)
- Authelia config        mfa/authelia/configuration.yml (access_control, session, regulation)
- Phase 7 reports        MFA web-access test, ES snapshot + off-host backup, least-privilege review
- Phase 5 audit CSV      A.8.20 network/TLS control row
- Elasticsearch          index settings (creation date, lifecycle) via the read-only dashboard account
- Live TLS probe         handshake to the Elasticsearch HTTPS endpoint with CA verification

This module is separate from the Phase 5 NIST CSF / ISO 27001 scoring and never writes to it.
"""

from __future__ import annotations

import csv
import json
import os
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
WINDOWS_STALE_DAYS = 30.0

EsGet = Callable[[str], Tuple[int, Any]]  # path -> (http_status, json body)


@dataclass
class EvidenceContext:
    windows_policy: Path = PROJECT_ROOT / "policy-module" / "data" / "windows_policy.json"
    authelia_config: Path = PROJECT_ROOT / "mfa" / "authelia" / "configuration.yml"
    phase7_reports: Path = PROJECT_ROOT / "phase-7" / "reports"
    phase5_reports: Path = PROJECT_ROOT / "phase-5" / "reports"
    es_get: Optional[EsGet] = None
    tls_target: Optional[Tuple[str, int, Optional[str]]] = None  # host, port, CA file
    now: Optional[datetime] = None
    _cache: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_env(cls, **kw: Any) -> "EvidenceContext":
        env = os.environ
        base = cls(**kw)
        if env.get("POLICY_WINDOWS_JSON"):
            base.windows_policy = Path(env["POLICY_WINDOWS_JSON"])
        if env.get("POLICY_AUTHELIA_CONFIG"):
            base.authelia_config = Path(env["POLICY_AUTHELIA_CONFIG"])
        if env.get("POLICY_PHASE7_REPORTS"):
            base.phase7_reports = Path(env["POLICY_PHASE7_REPORTS"])
        if env.get("POLICY_PHASE5_REPORTS"):
            base.phase5_reports = Path(env["POLICY_PHASE5_REPORTS"])
        return base

    def utcnow(self) -> datetime:
        return self.now or datetime.now(timezone.utc)


# ------------------------------------------------------------------------------------------ helpers
def _parse_ts(v: Any) -> Optional[datetime]:
    if not v:
        return None
    s = str(v).strip().replace("Z", "+00:00")
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?([+-]\d{2}:\d{2})?$", s)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    try:
        dt = datetime.fromisoformat(m.group(1) + (frac[:7] if len(frac) <= 7 else "") + (m.group(3) or "+00:00"))
    except ValueError:
        dt = datetime.fromisoformat(m.group(1) + (m.group(3) or "+00:00"))
    return dt.astimezone(timezone.utc)


def _age_days(ctx: EvidenceContext, ts: Optional[datetime]) -> Optional[float]:
    return None if ts is None else round((ctx.utcnow() - ts).total_seconds() / 86400.0, 1)


def _load_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _latest(dirp: Path, pattern: str) -> Optional[Path]:
    try:
        files = sorted(dirp.glob(pattern), key=lambda p: p.name)
    except Exception:
        return None
    return files[-1] if files else None


def _rel(p: Optional[Path]) -> str:
    if p is None:
        return ""
    try:
        return str(p.resolve().relative_to(PROJECT_ROOT)).replace("\\", "/")
    except Exception:
        return str(p).replace("\\", "/")


def compare(observed: Any, operator: str, expected: Any) -> bool:
    if operator == "==":
        return observed == expected
    if observed is None:
        return False
    if operator == ">=":
        return float(observed) >= float(expected)
    if operator == "<=":
        return float(observed) <= float(expected)
    raise ValueError(f"unsupported operator {operator}")


def requirement_text(rule: Dict[str, Any]) -> str:
    if rule.get("parameter") == "manual":
        return "manual review"
    v = rule.get("value")
    v = "required" if v is True else ("not required" if v is False else v)
    scope = f" (scope: {rule['scope']})" if rule.get("scope") else ""
    unit = f" {rule['unit']}" if rule.get("unit") and not isinstance(rule.get("value"), bool) else ""
    return f"{rule['parameter']} {rule['operator']} {v}{unit}{scope}"


def _res(status: str, observed: Any, evidence: str, refs: List[str], collected: Optional[str] = None,
         notes: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"status": status, "observed": observed, "evidence": evidence, "evidence_refs": [r for r in refs if r],
            "evidence_collected_utc": collected, "notes": notes or []}


def _not_evidenced(why: str, refs: Optional[List[str]] = None) -> Dict[str, Any]:
    return _res("Not evidenced", None, why, refs or [])


# ------------------------------------------------------------------------------------------ sources
def windows(ctx: EvidenceContext) -> Tuple[Optional[Dict[str, Any]], str, Optional[str]]:
    """(snapshot or None, reason, collected_utc). Stale (> 30 days) snapshots are not used."""
    if "win" in ctx._cache:
        return ctx._cache["win"]
    snap = _load_json(ctx.windows_policy)
    if not snap:
        out = (None, f"No Windows policy snapshot at {_rel(ctx.windows_policy)} "
                     "(run scripts/collect_windows_policy.ps1).", None)
    else:
        ts = _parse_ts(snap.get("collected_utc"))
        age = _age_days(ctx, ts)
        if age is None or age > WINDOWS_STALE_DAYS:
            out = (None, f"Windows policy snapshot is stale or undated (age {age} days > {WINDOWS_STALE_DAYS:.0f}); "
                         "re-run scripts/collect_windows_policy.ps1.", snap.get("collected_utc"))
        else:
            out = (snap, "", snap.get("collected_utc"))
    ctx._cache["win"] = out
    return out


def authelia(ctx: EvidenceContext) -> Optional[Dict[str, Any]]:
    """Minimal read of the Authelia YAML (no PyYAML dependency): the fields this evaluator needs."""
    if "authelia" in ctx._cache:
        return ctx._cache["authelia"]
    try:
        text = ctx.authelia_config.read_text(encoding="utf-8")
    except Exception:
        ctx._cache["authelia"] = None
        return None

    def section(name: str) -> str:
        m = re.search(r"^" + name + r":\s*\n((?:[ \t]+.*\n|\s*\n)*)", text + "\n", re.M)
        return m.group(1) if m else ""

    def val(block: str, key: str) -> Optional[str]:
        m = re.search(r"^\s+" + key + r":\s*'?([^'\n#]+)'?", block, re.M)
        return m.group(1).strip() if m else None

    ac = section("access_control")
    domains_2fa: List[str] = []
    for rm in re.finditer(r"-\s*domain:\s*\n((?:\s+-\s*'?[^\n]+'?\n)+)\s*policy:\s*'?(\w+)'?", ac):
        if rm.group(2) == "two_factor":
            domains_2fa += [d.strip().strip("'\"") for d in re.findall(r"-\s*'?([^'\n]+)'?", rm.group(1))]
    sess = section("session")
    reg = section("regulation")
    out = {
        "default_policy": val(ac, "default_policy"),
        "two_factor_domains": domains_2fa,
        "session_inactivity": val(sess, "inactivity"),
        "session_expiration": val(sess, "expiration"),
        "regulation_max_retries": val(reg, "max_retries"),
        "regulation_ban_time": val(reg, "ban_time"),
    }
    ctx._cache["authelia"] = out
    return out


def _duration_days(v: Optional[str]) -> Optional[float]:
    """ES time unit ('365d', '12h', '0ms') -> days."""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(d|h|m|s|ms|micros|nanos)\s*$", str(v or ""))
    if not m:
        return None
    n = float(m.group(1))
    return {"d": n, "h": n / 24, "m": n / 1440, "s": n / 86400, "ms": n / 86400000,
            "micros": n / 8.64e10, "nanos": n / 8.64e13}[m.group(2)]


def _duration_minutes(v: Optional[str]) -> Optional[float]:
    if not v:
        return None
    m = re.match(r"^\s*(\d+)\s*([smhd]?)\s*$", str(v))
    if not m:
        return None
    n, u = int(m.group(1)), m.group(2) or "s"
    return {"s": n / 60.0, "m": float(n), "h": n * 60.0, "d": n * 1440.0}[u]


# ------------------------------------------------------------------------------------------ checks
def _win_check(ctx: EvidenceContext, rule: Dict[str, Any], section: str, key: str, label: str,
               transform: Optional[Callable[[Any, Dict[str, Any]], Any]] = None, extra: str = "") -> Dict[str, Any]:
    snap, why, collected = windows(ctx)
    if snap is None:
        return _not_evidenced(why, [_rel(ctx.windows_policy)])
    sec = snap.get(section) or {}
    observed = sec.get(key)
    if transform:
        observed = transform(observed, sec)
    if observed is None:
        return _res("Not evidenced", None, f"{label}: value not present in the Windows snapshot ({sec.get('error', 'missing')}).",
                    [_rel(ctx.windows_policy)], collected)
    ok = compare(observed, rule["operator"], rule["value"])
    shown = "unlimited/never" if observed == float("inf") else observed
    ev = f"{label} on {snap.get('host')}: {shown} (policy requires {rule['operator']} {rule['value']}). Source: {sec.get('source')}."
    return _res("Pass" if ok else "Fail", shown, ev + (" " + extra if extra else ""), [_rel(ctx.windows_policy)], collected)


def check_password_min_length(ctx, rule):
    return _win_check(ctx, rule, "accounts", "min_password_length", "Minimum password length (local policy)")


def check_password_max_age(ctx, rule):
    def tf(v, sec):
        raw = str(sec.get("max_password_age_raw") or "")
        if raw.lower().startswith("unlimited"):
            return float("inf")
        return v
    return _win_check(ctx, rule, "accounts", "max_password_age_days", "Maximum password age (days, local policy)", tf)


def check_lockout(ctx, rule):
    a = authelia(ctx) or {}
    extra = ""
    if a.get("regulation_max_retries"):
        extra = (f"Web (Authelia) regulation for soc/kibana: ban after {a['regulation_max_retries']} failed attempts "
                 f"for {a.get('regulation_ban_time')} (informational).")

    def tf(v, sec):
        raw = str(sec.get("lockout_threshold_raw") or "")
        if raw.lower().startswith("never") or v == 0:
            return float("inf")  # 0 = accounts never lock
        return v
    return _win_check(ctx, rule, "accounts", "lockout_threshold", "Account lockout threshold (failed logons, local policy)",
                      tf, extra)


def check_mfa(ctx, rule):
    a = authelia(ctx)
    rep = _latest(ctx.phase7_reports, "mfa_web_access_test_*.json")
    test = _load_json(rep) if rep else None
    if not a or not test:
        return _not_evidenced("MFA evidence missing: need mfa/authelia/configuration.yml and a phase-7 "
                              "mfa_web_access_test_*.json report.", [_rel(ctx.authelia_config), _rel(rep)])
    refs = [_rel(ctx.authelia_config), _rel(rep)]
    web_ok = bool(a["two_factor_domains"]) and a.get("default_policy") == "deny" and test.get("verdict") == "PASS"
    scope = str(rule.get("scope") or "all")
    not_cov = test.get("not_covered") or []
    base = (f"Authelia access_control default_policy={a.get('default_policy')}, two_factor for "
            f"{', '.join(a['two_factor_domains']) or 'no domains'}; automated MFA test {test.get('verdict')} "
            f"({test.get('generated_utc', '')[:19]}Z).")
    if scope == "remote":
        status = "Pass" if web_ok else "Fail"
        ev = base + " Remote access to the SOC web apps goes only through the 443 MFA proxy."
    else:
        status = "Fail"
        ev = (base + f" Scope '{scope}' is wider than what MFA protects. Not covered: " + "; ".join(not_cov[:4]) + ".")
    return _res(status, {"web_two_factor": web_ok, "scope_checked": scope}, ev, refs, test.get("generated_utc"))


def check_log_retention(ctx, rule):
    if ctx.es_get is None:
        return _not_evidenced("Elasticsearch is not reachable from the evaluator (no read-only client configured).")
    try:
        code, body = ctx.es_get("sentinel-*/_settings/index.creation_date,index.lifecycle.name?flat_settings=true")
    except Exception as exc:
        return _not_evidenced(f"Elasticsearch read failed: {type(exc).__name__}.")
    if code != 200 or not isinstance(body, dict) or not body:
        return _not_evidenced(f"Elasticsearch index settings not readable (HTTP {code}).")
    created, managed = [], []
    for idx, v in body.items():
        st = (v or {}).get("settings", {})
        if st.get("index.creation_date"):
            created.append((int(st["index.creation_date"]), idx))
        if st.get("index.lifecycle.name"):
            managed.append(f"{idx}->{st['index.lifecycle.name']}")
    if not created:
        return _not_evidenced("No sentinel-* index creation dates were readable.")
    oldest_ms, oldest_idx = min(created)
    oldest = datetime.fromtimestamp(oldest_ms / 1000.0, tz=timezone.utc)
    age = _age_days(ctx, oldest)
    need = float(rule["value"])
    ev = (f"{len(created)} sentinel-* indices; oldest is {oldest_idx} created {oldest.date()} ({age} days ago). "
          f"ILM/lifecycle-managed indices: {len(managed)}.")
    refs = ["elasticsearch: sentinel-*/_settings (read-only dashboard account)"]
    if managed:
        names = sorted({m.split("->", 1)[1] for m in managed})
        deletes: List[str] = []
        for name in names:
            try:
                pc, pb = ctx.es_get(f"_ilm/policy/{name}")
            except Exception as exc:
                pc, pb = 0, None
            if pc != 200 or not isinstance(pb, dict) or name not in pb:
                return _res("Not evidenced", age, ev + f" Lifecycle policy '{name}' is not readable (HTTP {pc}), so the "
                            "retention period cannot be confirmed.", refs, ctx.utcnow().isoformat())
            phases = (pb[name].get("policy") or {}).get("phases") or {}
            dele = phases.get("delete")
            if dele is not None:
                min_age = _duration_days(dele.get("min_age", "0ms"))
                if min_age is None or min_age < need:
                    return _res("Fail", age, ev + f" Lifecycle policy '{name}' deletes data after "
                                f"{dele.get('min_age', '0ms')}, which is shorter than the required {need:g} days.",
                                refs + [f"elasticsearch: _ilm/policy/{name}"], ctx.utcnow().isoformat())
                deletes.append(f"{name}: delete after {dele.get('min_age')}")
            else:
                deletes.append(f"{name}: no delete phase")
        refs = refs + [f"elasticsearch: _ilm/policy/{n}" for n in names]
        ev += " Lifecycle policies: " + "; ".join(deletes) + "."
        if age is not None and age >= need:
            return _res("Pass", age, ev + f" No policy deletes data before {need:g} days, and data has been retained "
                        f"{age} >= {need:g} days.", refs, ctx.utcnow().isoformat())
        return _res("Not evidenced", age, ev + f" No policy deletes data before {need:g} days, but the platform has only "
                    f"run {age} days, so a {need:g}-day retention cannot be demonstrated yet.", refs, ctx.utcnow().isoformat())
    if age is not None and age >= need:
        return _res("Pass", age, ev + f" No deletion/lifecycle policy, and data has been retained {age} >= {need:g} days.",
                    refs, ctx.utcnow().isoformat())
    return _res("Not evidenced", age, ev + f" No deletion/lifecycle policy is configured, but the platform has only "
                f"run {age} days, so a {need:g}-day retention cannot be demonstrated yet.", refs, ctx.utcnow().isoformat(),
                ["Re-evaluate once the oldest index is older than the required period."])


def check_backup_frequency(ctx, rule):
    snap, why, collected = windows(ctx)
    rep = _latest(ctx.phase7_reports, "es_snapshot_*.json")
    rj = _load_json(rep) if rep else None
    candidates = []
    if snap and (snap.get("backups") or {}).get("latest_snapshot_utc"):
        candidates.append((_parse_ts(snap["backups"]["latest_snapshot_utc"]), "ES snapshot repository (snap-*.dat timestamp)"))
    if rj and rj.get("state") == "SUCCESS":
        candidates.append((_parse_ts(rj.get("generated_utc")), f"phase-7 snapshot report {rj.get('snapshot')}"))
    candidates = [c for c in candidates if c[0]]
    if not candidates:
        return _not_evidenced("No successful Elasticsearch snapshot evidence found.", [_rel(rep), _rel(ctx.windows_policy)])
    latest, src = max(candidates, key=lambda c: c[0])
    age = _age_days(ctx, latest)
    tasks = (snap or {}).get("backups", {}).get("scheduled_tasks") if snap else None
    sched = "no scheduled Sentinel snapshot task found (snapshots are run manually)" if tasks == [] else (
        f"scheduled tasks: {', '.join(t.get('name', '') for t in tasks)}" if tasks else "scheduled-task data not collected")
    ok = age is not None and age <= float(rule["value"])
    ev = (f"Latest successful backup: {latest.isoformat()[:19]}Z from {src} ({age} days ago); policy requires a backup "
          f"at least every {rule['value']} day(s). {sched.capitalize()}.")
    return _res("Pass" if ok else "Fail", age, ev, [_rel(rep), _rel(ctx.windows_policy)], latest.isoformat())


def check_backup_offsite(ctx, rule):
    rep = _latest(ctx.phase7_reports, "offhost_backup_*.json")
    rj = _load_json(rep) if rep else None
    if not rj:
        return _not_evidenced("No off-host backup report (phase-7/reports/offhost_backup_*.json).", [_rel(rep)])
    ok = rj.get("verdict") == "VERIFIED" and int(rj.get("mismatch_count") or 0) == 0 and int(rj.get("missing_count") or 0) == 0
    ev = (f"Off-host copy to {rj.get('destination_kind')} ({rj.get('destination')}): verdict {rj.get('verdict')}, "
          f"{rj.get('verified_file_count')}/{rj.get('source_file_count')} files verified, mismatches {rj.get('mismatch_count')}, "
          f"at {str(rj.get('generated_utc'))[:19]}Z.")
    notes = ["OneDrive is a cloud-synced folder on the same PC; it is off-host only once OneDrive has synced."]
    return _res("Pass" if ok else "Fail", rj.get("verdict"), ev, [_rel(rep)], rj.get("generated_utc"), notes)


def _tls_probe(target: Tuple[str, int, Optional[str]]) -> Dict[str, Any]:
    host, port, ca = target
    ctxs = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctxs.check_hostname = False  # internal CA cert is issued for the service name; chain is still verified
    ctxs.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((host, int(port)), timeout=5) as sock:
        with ctxs.wrap_socket(sock) as tls:
            return {"version": tls.version(), "cipher": (tls.cipher() or ("",))[0]}


def check_tls(ctx, rule):
    refs: List[str] = []
    parts: List[str] = []
    probe = None
    if ctx.tls_target:
        try:
            probe = _tls_probe(ctx.tls_target)
            parts.append(f"Live TLS handshake to Elasticsearch {ctx.tls_target[0]}:{ctx.tls_target[1]} with CA-verified chain: "
                         f"{probe['version']} ({probe['cipher']}).")
            refs.append(f"live probe {ctx.tls_target[0]}:{ctx.tls_target[1]}")
        except Exception as exc:
            parts.append(f"Live TLS probe failed: {type(exc).__name__}.")
    p5 = ctx.phase5_reports / "compliance_audit_results.csv"
    a820 = None
    try:
        with p5.open(encoding="utf-8") as fh:
            a820 = next((r for r in csv.DictReader(fh) if r.get("control_id") == "A.8.20"), None)
    except Exception:
        pass
    if a820:
        parts.append(f"Phase 5 A.8.20: {a820.get('status')} - {a820.get('evidence_summary', '')[:160]}")
        refs.append(_rel(p5) + " (A.8.20)")
    if probe is None and not a820:
        return _not_evidenced("No TLS evidence: live probe unavailable and no Phase 5 A.8.20 row.", refs)
    if probe is None:
        return _res("Not evidenced", None, " ".join(parts) + " (live probe needed to confirm).", refs)
    ver = {"TLSv1": 1.0, "TLSv1.1": 1.1, "TLSv1.2": 1.2, "TLSv1.3": 1.3}.get(probe["version"], 0.0)
    if rule["operator"] == ">=":
        ok = ver >= float(rule["value"])
    else:
        ok = ver >= 1.2
    notes = ["Plain-HTTP services exist on loopback only (dashboard 8080, Phase 3 8000/8001); remote access is HTTPS via the MFA proxy."]
    return _res("Pass" if ok else "Fail", probe["version"], " ".join(parts), refs, ctx.utcnow().isoformat(), notes)


def check_session_timeout(ctx, rule):
    a = authelia(ctx)
    snap, why, collected = windows(ctx)
    need = float(rule["value"])
    comps, statuses, refs = [], [], []
    if a and a.get("session_inactivity"):
        web = _duration_minutes(a["session_inactivity"])
        ok = web is not None and web <= need
        statuses.append("Pass" if ok else "Fail")
        comps.append(f"SOC web sessions (Authelia): inactivity timeout {a['session_inactivity']} -> {'meets' if ok else 'exceeds'} {need:g} min.")
        refs.append(_rel(ctx.authelia_config))
    if snap:
        sl = snap.get("screen_lock") or {}
        limit = sl.get("machine_inactivity_limit_seconds")
        ss_to = sl.get("screensaver_timeout_seconds")
        if limit:
            ok = limit / 60.0 <= need
            comps.append(f"Workstation inactivity limit (policy): {limit / 60.0:g} min.")
        elif sl.get("screensaver_secure") and ss_to:
            ok = ss_to / 60.0 <= need
            comps.append(f"Password-protected screen saver after {ss_to / 60.0:g} min.")
        else:
            ok = False
            comps.append("Workstation: no machine inactivity limit and no password-protected screen saver timeout configured "
                         f"(screensaver_secure={sl.get('screensaver_secure')}, timeout={ss_to}).")
        statuses.append("Pass" if ok else "Fail")
        refs.append(_rel(ctx.windows_policy))
    if not statuses:
        return _not_evidenced("No session-timeout evidence (Authelia config / Windows snapshot missing). " + why)
    status = "Fail" if "Fail" in statuses else "Pass"
    notes = ["Windows power/sleep sign-in settings are not collected; only screen-saver lock and inactivity policy are."]
    return _res(status, {"components": len(statuses), "failing": statuses.count("Fail")}, " ".join(comps), refs, collected, notes)


def check_access_review(ctx, rule):
    rep = ctx.phase7_reports / "least_privilege_check.json"
    rj = _load_json(rep)
    if not rj or not rj.get("generated_utc"):
        return _not_evidenced("No access review record (phase-7/reports/least_privilege_check.json).", [_rel(rep)])
    ts = _parse_ts(rj["generated_utc"])
    age = _age_days(ctx, ts)
    ok = rj.get("overall") == "PASS" and age is not None and age <= float(rule["value"])
    ev = (f"Last automated least-privilege review of the Elasticsearch service accounts: {rj.get('overall')} at "
          f"{rj['generated_utc'][:19]}Z ({age} days ago); policy requires a review every {rule['value']} days.")
    notes = ["Covers Elasticsearch service/role privileges only; Windows local admin membership review is not evidenced."]
    return _res("Pass" if ok else "Fail", age, ev, [_rel(rep)], rj["generated_utc"], notes)


def check_patching(ctx, rule):
    snap, why, collected = windows(ctx)
    if snap is None:
        return _not_evidenced(why, [_rel(ctx.windows_policy)])
    p = snap.get("patching") or {}
    if p.get("pending_error") or p.get("pending_count") is None:
        return _res("Not evidenced", None, f"Pending-update data unavailable ({p.get('pending_error', 'not collected')}).",
                    [_rel(ctx.windows_policy)], collected)
    need = float(rule["value"])
    last_scan = _parse_ts(p.get("wu_last_search_success_utc"))
    scan_age = _age_days(ctx, last_scan)
    overdue = []
    for u in p.get("pending_updates") or []:
        if u.get("msrc_severity") in ("Critical", "Important"):
            age = _age_days(ctx, _parse_ts(u.get("released_utc")))
            if age is not None and age > need:
                overdue.append(f"{u.get('title')} ({u.get('msrc_severity')}, released {age} days ago)")
    info = (f"Windows Update last successful scan {str(p.get('wu_last_search_success_utc'))[:19]}Z ({scan_age} days ago): "
            f"{p.get('pending_count')} pending, {p.get('pending_critical_count')} Critical, {p.get('pending_important_count')} Important. "
            f"Newest installed OS hot-fix: {p.get('latest_hotfix_id')} on {str(p.get('latest_installed_utc'))[:10]} "
            f"({p.get('days_since_latest')} days ago); OS build {p.get('os_build')}.")
    refs = [_rel(ctx.windows_policy)]
    if overdue:
        return _res("Fail", len(overdue), info + " Overdue: " + "; ".join(overdue[:3]), refs, collected)
    if scan_age is None or scan_age > need:
        return _res("Not evidenced", None, info + f" The last update scan is older than {need:g} days, so current exposure is unknown.",
                    refs, collected)
    notes = []
    if (p.get("days_since_latest") or 0) > 60:
        notes.append("Get-HotFix shows no OS cumulative update for over 60 days; Windows reports none pending - "
                     "check Windows Update manually before relying on this Pass.")
    return _res("Pass", 0, info + f" No Critical/Important update pending longer than {need:g} days.", refs, collected, notes)


def check_removable(ctx, rule):
    def tf(v, sec):
        if v is None and sec.get("removable_storage_deny_all") is None:
            return None
        return bool(v) or bool(sec.get("removable_storage_deny_all"))
    return _win_check(ctx, rule, "removable_media", "usb_storage_blocked", "USB mass-storage blocked (USBSTOR / Deny_All policy)", tf)


def check_antivirus(ctx, rule):
    snap, why, collected = windows(ctx)
    if snap is None:
        return _not_evidenced(why, [_rel(ctx.windows_policy)])
    av = snap.get("antivirus") or {}
    if not av.get("available"):
        return _res("Not evidenced", None, f"Defender status unavailable ({av.get('error', 'not collected')}).",
                    [_rel(ctx.windows_policy)], collected)
    on = bool(av.get("antivirus_enabled")) and bool(av.get("realtime_protection_enabled"))
    sig_age = _age_days(ctx, _parse_ts(av.get("signature_last_updated")))
    ev = (f"Microsoft Defender on {snap.get('host')}: antivirus_enabled={av.get('antivirus_enabled')}, "
          f"real-time={av.get('realtime_protection_enabled')}, signatures updated {sig_age} days ago.")
    status = "Pass" if on == bool(rule["value"]) else "Fail"
    notes = ["Signatures older than 7 days."] if sig_age and sig_age > 7 else []
    return _res(status, on, ev, [_rel(ctx.windows_policy)], collected, notes)


CHECKS: Dict[str, Callable[[EvidenceContext, Dict[str, Any]], Dict[str, Any]]] = {
    "password.min_length": check_password_min_length,
    "password.max_age_days": check_password_max_age,
    "account.lockout_threshold": check_lockout,
    "mfa.required": check_mfa,
    "logs.retention_days": check_log_retention,
    "backup.frequency_days": check_backup_frequency,
    "backup.offsite": check_backup_offsite,
    "encryption.in_transit": check_tls,
    "session.idle_timeout_minutes": check_session_timeout,
    "access_review.period_days": check_access_review,
    "patching.critical_days": check_patching,
    "removable_media.blocked": check_removable,
    "antivirus.enabled": check_antivirus,
}


def evaluate_rule(ctx: EvidenceContext, rule: Dict[str, Any]) -> Dict[str, Any]:
    if rule.get("parameter") == "manual" or rule.get("operator") == "manual":
        res = _res("Manual", None, "Not machine-checkable: needs an auditor's judgement and documentary evidence.", [])
    else:
        fn = CHECKS.get(rule.get("parameter"))
        if fn is None:
            res = _not_evidenced(f"No evidence source is implemented for parameter {rule.get('parameter')}.")
        else:
            try:
                res = fn(ctx, rule)
            except Exception as exc:  # never turn an error into a Pass
                res = _not_evidenced(f"Evidence check error: {type(exc).__name__}: {str(exc)[:160]}")
    return {
        "rule_id": rule["id"], "category": rule.get("category"), "parameter": rule.get("parameter"),
        "requirement": requirement_text(rule), "rule_status": rule.get("status"),
        "source_text": rule.get("source_text"), "location": rule.get("location"),
        "mapping": rule.get("mapping"), **res,
    }


def evaluate(ctx: EvidenceContext, document: Optional[Dict[str, Any]], rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    active = [r for r in rules if r.get("status") in ("confirmed", "edited")]
    skipped = {s: sum(1 for r in rules if r.get("status") == s) for s in ("proposed", "rejected")}
    results = [evaluate_rule(ctx, r) for r in active]
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("Pass", "Fail", "Not evidenced", "Manual")}
    decided = counts["Pass"] + counts["Fail"]
    return {
        "schema": "sentinel-policy-results-v1",
        "label": "Organisation Policy Compliance (separate from the Phase 5 NIST CSF 2.0 / ISO 27001:2022 score)",
        "evaluated_utc": ctx.utcnow().isoformat(),
        "document": {k: document.get(k) for k in ("id", "filename", "sha256", "uploaded_utc")} if document else None,
        "rules_total": len(rules),
        "rules_evaluated": len(active),
        "rules_not_evaluated": skipped,
        "counts": counts,
        "pass_rate_of_evidenced": round(100.0 * counts["Pass"] / decided, 1) if decided else None,
        "evidence_coverage": round(100.0 * decided / len(results), 1) if results else None,
        "method": "Deterministic checks on read-only evidence; 'Not evidenced' when no source exists. "
                  "Not a certification and not part of the Phase 5 score.",
        "results": results,
    }
