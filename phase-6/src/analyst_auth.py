"""Per-analyst API tokens for Sentinel-AI triage writes (Phase 6).

Design
- Each analyst gets a random token of the form  sat_<token_id>_<secret>.
- Only a salted PBKDF2-HMAC-SHA256 hash of the token is stored (config/analysts.json, gitignored);
  the plaintext is shown once by scripts/create_analyst_token.py and never written to disk.
- The analyst identity for a triage change comes from the token, not from free text in the request.
- Verification uses hmac.compare_digest (constant time). An unknown token_id still costs one PBKDF2
  run against a dummy hash, so response time does not reveal which token ids exist.
- Fail-closed: if no (enabled) analysts are configured, every triage write is refused.
- Every attempt (success, 400, 401, 503) is appended to alert_triage_audit.jsonl.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PHASE6_ROOT = Path(__file__).resolve().parents[1]
TOKEN_PREFIX = "sat"
PBKDF2_ITERATIONS = 120_000
TOKEN_HEADER = "X-Sentinel-Token"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{1,63}$")
_TOKEN_RE = re.compile(r"^sat_([0-9a-f]{12})_([A-Za-z0-9_\-]{32,128})$")
_AUDIT_LOCK = threading.Lock()
_DUMMY_SALT = bytes(16)
_DUMMY_HASH = hashlib.pbkdf2_hmac("sha256", b"sentinel-dummy-token", _DUMMY_SALT, PBKDF2_ITERATIONS).hex()


def default_analysts_file() -> Path:
    return Path(os.environ.get("SENTINEL_ANALYSTS_FILE", str(PHASE6_ROOT / "config" / "analysts.json")))


def _hash(token: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), salt, iterations).hex()


def load_analysts(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Read the analyst registry; a missing or malformed file means 'no analysts' (fail-closed)."""
    p = path or default_analysts_file()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    rows = data.get("analysts") if isinstance(data, dict) else None
    return [r for r in (rows or []) if isinstance(r, dict) and r.get("token_id") and r.get("hash") and r.get("salt")]


def active_analysts(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    return [a for a in load_analysts(path) if not a.get("disabled")]


def validate_name(name: str) -> str:
    clean = str(name or "").strip()
    if not _NAME_RE.match(clean):
        raise ValueError("Analyst name must be 2-64 characters: letters, digits, space, dot, underscore or hyphen.")
    return clean


def create_analyst(name: str, path: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    """Add an analyst and return (plaintext_token, stored_record). The plaintext is not stored."""
    clean = validate_name(name)
    p = path or default_analysts_file()
    try:
        data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    except Exception as exc:
        raise ValueError(f"Cannot parse existing analyst file {p.name}: {exc}") from exc
    if not isinstance(data, dict):
        data = {}
    rows = data.get("analysts") or []
    existing_ids = {r.get("token_id") for r in rows}
    token_id = secrets.token_hex(6)
    while token_id in existing_ids:
        token_id = secrets.token_hex(6)
    token = f"{TOKEN_PREFIX}_{token_id}_{secrets.token_urlsafe(32)}"
    salt = secrets.token_bytes(16)
    record = {
        "name": clean,
        "token_id": token_id,
        "salt": salt.hex(),
        "hash": _hash(token, salt, PBKDF2_ITERATIONS),
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "disabled": False,
    }
    rows.append(record)
    data["version"] = 1
    data["note"] = "Salted PBKDF2 hashes of analyst triage tokens. Plaintext tokens are never stored. Do not commit."
    data["analysts"] = rows
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, p)
    return token, record


def revoke_analyst(token_id: str, path: Optional[Path] = None) -> bool:
    p = path or default_analysts_file()
    data = json.loads(p.read_text(encoding="utf-8"))
    hit = False
    for r in data.get("analysts") or []:
        if r.get("token_id") == token_id:
            r["disabled"] = True
            hit = True
    if hit:
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return hit


def authenticate(token: Optional[str], analysts: List[Dict[str, Any]]) -> Optional[str]:
    """Return the analyst name for a valid token, else None. Constant-time hash comparison."""
    m = _TOKEN_RE.match(str(token or "").strip())
    token_id = m.group(1) if m else ""
    record = next((a for a in analysts if a.get("token_id") == token_id and not a.get("disabled")), None) if m else None
    if record is None:
        # Spend the same work as a real check so unknown ids are not distinguishable by timing.
        hmac.compare_digest(_hash(str(token or ""), _DUMMY_SALT, PBKDF2_ITERATIONS), _DUMMY_HASH)
        return None
    try:
        salt = bytes.fromhex(str(record["salt"]))
        iterations = int(record.get("iterations") or PBKDF2_ITERATIONS)
    except (ValueError, TypeError):
        return None
    candidate = _hash(str(token).strip(), salt, iterations)
    if hmac.compare_digest(candidate, str(record["hash"])):
        return str(record.get("name") or "")
    return None


def audit_attempt(reports_dir: Path, **fields: Any) -> Dict[str, Any]:
    """Append one triage attempt (any outcome) to the append-only audit log. Never logs tokens."""
    row = {"event": "triage_attempt", "ts_utc": datetime.now(timezone.utc).isoformat()}
    for k, v in fields.items():
        row[k] = (str(v)[:200] if isinstance(v, str) else v)
    reports_dir.mkdir(parents=True, exist_ok=True)
    with _AUDIT_LOCK:
        with (reports_dir / "alert_triage_audit.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    return row
