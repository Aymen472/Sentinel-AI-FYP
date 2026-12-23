"""Live Windows scoring, rules layer v2: own-user baseline + attack rules around the FROZEN Phase 4 model.

Why (measured 2026-12-19 on every stored hour of this PC): the frozen model has never seen the live accounts, so its
"unusual login hour" feature compares them with synthetic employees and any evening work alerts. SYSTEM events were also
credited to the operator, and any -EncodedCommand / Invoke-Expression text counted as an attack.

What changes (the model bundle itself is only read):
  1. Frozen-model risk is capped at CONTEXT_CAP when the hour is usual for THIS user in their own earlier history.
     An unusual hour, or a user without enough history, keeps the full model risk.
  2. Volume rules (4672, PowerShell events) compare with the user's own 99th percentile, never below the old limits.
     Since 2026-12-21 an identical PowerShell command counts at most PS_REPEAT_CAP events per window (ps_volume), because
     polling loops of unchanged commands alerted every hour. The limit is the percentile of the same measure.
  3. PowerShell text counts only with an attack signature (see windows_cmdline_signals).
  4. Strong attack rules put the risk at STRONG_FLOOR or more, so a quiet attack is not hidden by a low model score.
  5. SYSTEM, service and virtual accounts are judged by rules only and are not credited to the operator.
  6. Data-theft rules (2026-12-23, data_theft_signals): many protected files read, files copied to USB, upload commands.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

BASELINE_PATH = Path(__file__).resolve().parents[1] / "data" / "live_baseline" / "user_baseline.json"
CONTEXT_CAP = 30.0
STRONG_FLOOR = 60.0
ALERT_AT = 45.0
MIN_HISTORY_HOURS = 40      # active hours needed before a user's own baseline is trusted
MIN_HOUR_DAYS = 2           # an hour is usual if the user was active then (+/- 1 h) on at least this many earlier days
MIN_4672, MIN_PS = 20, 25   # the limits used before; a personal limit is never lower
MIN_PROTECTED, MIN_USB = 20, 10  # distinct files in one window: read from a watched folder / written to a USB drive

STRONG_REASONS = {
    "credential_dump": "Credential dumping command (LSASS memory or SAM/NTDS copy)",
    "suspicious_task": "Scheduled task created with a script payload, or on another PC as SYSTEM",
    "suspicious_service": "Service installed that runs a shell or script payload",
    "account_created": "New local account created (Event 4720)",
    "log_cleared": "Security event log cleared (Event 1102)",
}
_GUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.I)
_SYSTEM = {"", "-", "system", "local service", "network service", "anonymous logon"}


def is_service_identity(name: str) -> bool:
    """SYSTEM, machine (PC$), window-manager, virtual-machine (GUID) and SQL service accounts: nobody logs in as these."""
    low = str(name or "").strip().lower()
    return (low in _SYSTEM or low.endswith("$") or low.startswith(("dwm-", "umfd-", "mssql$", "sqltelemetry$", "sqlagent$"))
            or bool(_GUID.match(low)))


def load_baseline(path: Optional[Path] = None) -> Dict[str, Any]:
    p = path or BASELINE_PATH
    try:
        return json.loads(p.read_text(encoding="utf-8")).get("users", {})
    except (OSError, ValueError):
        return {}


def p99(values: List[float]) -> float:
    v = sorted(values)
    return float(v[min(len(v) - 1, int(0.99 * len(v)))]) if v else 0.0


def make_baseline(history: List[Dict[str, Any]]) -> Dict[str, Any]:
    """history: one dict per active hour {date, hour, priv_4672, ps_events}. Pass earlier hours without rule hits only."""
    days: Dict[str, set] = {}
    for h in history:
        days.setdefault(str(int(h["hour"])), set()).add(h["date"])
    out = {
        "active_hours": len(history),
        "active_days": len({h["date"] for h in history}),
        "days_per_hour": {k: sorted(v) for k, v in sorted(days.items(), key=lambda kv: int(kv[0]))},
        "p99_priv_4672": p99([h["priv_4672"] for h in history]),
        "p99_ps_events": p99([h["ps_events"] for h in history]),
    }
    if history and all(h.get("ps_volume") is not None for h in history):  # never compare two different measures
        out["p99_ps_volume"] = p99([h["ps_volume"] for h in history])
    return out


def trusted(b: Optional[Dict[str, Any]]) -> bool:
    return bool(b) and int(b.get("active_hours", 0)) >= MIN_HISTORY_HOURS


def hour_is_usual(b: Dict[str, Any], hour: int) -> bool:
    seen = set()
    for h in (hour - 1, hour, hour + 1):
        seen |= set(b.get("days_per_hour", {}).get(str(h % 24), []))
    return len(seen) >= MIN_HOUR_DAYS


def rule_hits(sig: Dict[str, Any], b: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    own = b if trusted(b) else {}
    boost, reasons = 0.0, []
    by_volume = sig.get("ps_volume") is not None and (not own or "p99_ps_volume" in own)
    ps_count = sig["ps_volume"] if by_volume else sig.get("ps_events", 0)
    ps_limit = max(MIN_PS, float(own.get("p99_ps_volume" if by_volume else "p99_ps_events", 0)))
    priv_limit = max(MIN_4672, float(own.get("p99_priv_4672", 0)))
    if sig.get("suspicious_ps", 0) > 0:
        boost += 35.0
        reasons.append(f"Suspicious PowerShell execution signature detected ({sig['suspicious_ps']} event(s))")
    elif ps_count > ps_limit:
        boost += 15.0
        reasons.append(f"Elevated PowerShell activity ({ps_count} events in window, usual limit {ps_limit:.0f})")
    if sig.get("priv_4672", 0) > priv_limit:
        boost += 10.0
        reasons.append(f"High special-privilege assignment volume (Event 4672: {sig['priv_4672']}, usual limit {priv_limit:.0f})")
    if sig.get("failed_4625", 0) >= 3:
        boost += 20.0
        reasons.append(f"Repeated Windows logon failures (Event 4625: {sig['failed_4625']})")
    recon = sig.get("recon_kinds") or []
    if len(recon) >= 3:
        boost += 25.0
        reasons.append(f"Burst of discovery commands via Event 4688 ({len(recon)} kinds: {', '.join(recon)})")
    if sig.get("elevation_4688", 0) >= 1:
        boost += 10.0
        reasons.append(f"Process elevated (UAC) to full admin token (Event 4688: {sig['elevation_4688']})")
    theft = 0  # data-theft rules that are strong enough on their own
    n_read, n_usb = sig.get("protected_files_read", 0), sig.get("usb_files_written", 0)
    if n_read >= MIN_PROTECTED:
        theft += 1
        reasons.append(f"Mass read of protected files (Event 4663: {n_read} different files)")
    if n_usb >= MIN_USB:
        theft += 1
        reasons.append(f"Bulk copy to USB storage (Event 4663: {n_usb} different files)")
    elif n_usb or sig.get("usb_connected", 0):
        boost += 10.0
        reasons.append(f"USB storage used ({n_usb} file(s) written)")
    if sig.get("exfil_commands", 0) > 0:
        theft += 1
        reasons.append(f"Data upload or protected-folder packing command (Event 4688: {sig['exfil_commands']})")
    boost += 35.0 * theft
    strong = [k for k in STRONG_REASONS if sig.get(k, 0) > 0]
    reasons += [f"{STRONG_REASONS[k]} ({sig[k]})" for k in strong]
    boost += 35.0 * len(strong)
    is_strong = bool(strong) or theft > 0 or sig.get("suspicious_ps", 0) > 0 or sig.get("failed_4625", 0) >= 3 or len(recon) >= 3
    return {"boost": boost, "reasons": reasons, "strong": is_strong}


def severity(risk: float) -> str:
    return "high" if risk >= 75.0 else ("medium" if risk >= ALERT_AT else ("low" if risk >= 25.0 else "none"))


def score_live(model: Dict[str, Any], sig: Dict[str, Any], user: str, hour: int,
               baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Combine the frozen model's result with the rules. Returns a new score dict (same keys as the model's)."""
    out = dict(model)
    reasons = list(model["reasons"])
    base = float(model["risk_score"])
    context = "model risk used in full (not enough history for this user)"
    if is_service_identity(user):
        base, reasons, context = 0.0, [], "service account: rules only"
    elif trusted(baseline):
        if hour_is_usual(baseline, hour):
            base = min(base, CONTEXT_CAP)
            reasons = [r for r in reasons if not r.startswith("unusual_login_hour")]
            context = f"usual hour for this user: model risk capped at {CONTEXT_CAP:.0f}"
        else:
            context = "unusual hour for this user: model risk used in full"
    hits = rule_hits(sig, baseline)
    risk = base + hits["boost"]
    if hits["strong"]:
        risk = max(risk, STRONG_FLOOR)
    risk = round(min(100.0, risk), 2)
    out.update(risk_score=risk, severity=severity(risk), alert=risk >= ALERT_AT, reasons=reasons + hits["reasons"],
               model_risk_score=float(model["risk_score"]), context=context, rule_hit=bool(hits["strong"]))
    return out
