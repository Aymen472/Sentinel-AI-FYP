"""Policy document text extraction + deterministic rule extraction (Sentinel-AI Policy Compliance Module).

Design (examiner-facing):
- Input is a PDF (pypdf) or DOCX (python-docx). Size <= 10 MB, extension AND magic bytes must agree,
  and the file is only *parsed*: no macros, scripts or embedded objects are ever executed.
- Text is split into sentences that keep a location reference (page N for PDF, paragraph N for DOCX).
- Rules are found with an explainable pattern library (regular expressions, no LLM, no ML), so every
  proposed rule can show exactly which sentence and which pattern produced it.
- A sentence that reads like a requirement (must / shall / required / ...) but matches no measurable
  pattern becomes a "manual" rule, so nothing is silently dropped.
- Everything produced here is only a PROPOSAL: a human must confirm/edit/reject it before evaluation.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_BYTES = 10 * 1024 * 1024
ALLOWED = {".pdf": "pdf", ".docx": "docx"}

REQUIREMENT_RE = re.compile(
    r"\b(must|shall|required|requires|is mandatory|are mandatory|will be|are to be|is to be|"
    r"must not|shall not|prohibited|not permitted|is not allowed|are not allowed)\b",
    re.I,
)

# --------------------------------------------------------------------------------------------- mapping
# Control references for each measurable parameter (NIST CSF 2.0 subcategories, ISO/IEC 27001:2022 Annex A).
MAPPING: Dict[str, Dict[str, List[str]]] = {
    "password.min_length": {"nist_csf": ["PR.AA-01"], "iso27001": ["A.5.17"]},
    "password.max_age_days": {"nist_csf": ["PR.AA-01"], "iso27001": ["A.5.17"]},
    "account.lockout_threshold": {"nist_csf": ["PR.AA-03"], "iso27001": ["A.8.5"]},
    "mfa.required": {"nist_csf": ["PR.AA-03"], "iso27001": ["A.8.5"]},
    "logs.retention_days": {"nist_csf": ["PR.PS-04"], "iso27001": ["A.8.15"]},
    "backup.frequency_days": {"nist_csf": ["PR.DS-11"], "iso27001": ["A.8.13"]},
    "backup.offsite": {"nist_csf": ["PR.DS-11"], "iso27001": ["A.8.13"]},
    "encryption.in_transit": {"nist_csf": ["PR.DS-02"], "iso27001": ["A.8.24", "A.8.20"]},
    "session.idle_timeout_minutes": {"nist_csf": ["PR.AA-03"], "iso27001": ["A.8.5", "A.7.7"]},
    "access_review.period_days": {"nist_csf": ["PR.AA-05"], "iso27001": ["A.5.18"]},
    "patching.critical_days": {"nist_csf": ["PR.PS-02", "ID.RA-01"], "iso27001": ["A.8.8"]},
    "removable_media.blocked": {"nist_csf": ["PR.DS-01"], "iso27001": ["A.7.10"]},
    "antivirus.enabled": {"nist_csf": ["DE.CM-09"], "iso27001": ["A.8.7"]},
}

CATEGORY = {
    "password.min_length": "Password policy",
    "password.max_age_days": "Password policy",
    "account.lockout_threshold": "Account lockout",
    "mfa.required": "Multi-factor authentication",
    "logs.retention_days": "Logging & retention",
    "backup.frequency_days": "Backup",
    "backup.offsite": "Backup",
    "encryption.in_transit": "Encryption",
    "session.idle_timeout_minutes": "Session management",
    "access_review.period_days": "Access review",
    "patching.critical_days": "Patch management",
    "removable_media.blocked": "Removable media",
    "antivirus.enabled": "Malware protection",
}

EVIDENCE_SOURCE = {
    "password.min_length": "windows_net_accounts",
    "password.max_age_days": "windows_net_accounts",
    "account.lockout_threshold": "windows_net_accounts",
    "mfa.required": "authelia_config+mfa_test_report",
    "logs.retention_days": "elasticsearch_index_settings",
    "backup.frequency_days": "es_snapshot_reports",
    "backup.offsite": "offhost_backup_report",
    "encryption.in_transit": "live_tls_probe+phase5_A.8.20",
    "session.idle_timeout_minutes": "authelia_config+windows_screen_lock",
    "access_review.period_days": "least_privilege_review_report",
    "patching.critical_days": "windows_update_history",
    "removable_media.blocked": "windows_usbstor_registry",
    "antivirus.enabled": "windows_defender_status",
}


# --------------------------------------------------------------------------------------------- input
class PolicyInputError(ValueError):
    """Rejected upload (size, type, magic bytes, unreadable)."""


@dataclass
class Sentence:
    text: str
    location: str  # "page 2" / "paragraph 14"
    index: int


def check_upload(filename: str, data: bytes) -> str:
    """Return 'pdf' or 'docx' or raise PolicyInputError. Extension and magic bytes must agree."""
    if not data:
        raise PolicyInputError("Empty file.")
    if len(data) > MAX_BYTES:
        raise PolicyInputError(f"File too large ({len(data)} bytes); the limit is {MAX_BYTES} bytes (10 MB).")
    ext = Path(str(filename or "")).suffix.lower()
    kind = ALLOWED.get(ext)
    if not kind:
        raise PolicyInputError("Only .pdf and .docx policy documents are accepted.")
    if kind == "pdf" and not data[:1024].lstrip().startswith(b"%PDF-"):
        raise PolicyInputError("File extension is .pdf but the content is not a PDF (magic bytes %PDF- missing).")
    if kind == "docx":
        if not data.startswith(b"PK\x03\x04"):
            raise PolicyInputError("File extension is .docx but the content is not a ZIP/OOXML package.")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
                if "word/document.xml" not in names or "[Content_Types].xml" not in names:
                    raise PolicyInputError("ZIP package is not a Word document (word/document.xml missing).")
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    raise PolicyInputError("Macro-enabled content (vbaProject.bin) is not accepted.")
                total = sum(i.file_size for i in zf.infolist())
                if total > 20 * MAX_BYTES:
                    raise PolicyInputError("Document expands to an unreasonable size (possible zip bomb).")
        except zipfile.BadZipFile as exc:
            raise PolicyInputError(f"Corrupt DOCX package: {exc}") from exc
    return kind


_SPLIT_RE = re.compile(r"(?<=[.;!?])\s+(?=[A-Z0-9(\"'])")


def _split(text: str) -> List[str]:
    text = re.sub(r"\s+", " ", text or "").strip()
    if not text:
        return []
    parts = [p.strip() for p in _SPLIT_RE.split(text) if p.strip()]
    return [p for p in parts if len(p) >= 3]


def extract_sentences(kind: str, data: bytes) -> Tuple[List[Sentence], Dict[str, Any]]:
    """Parse the document (never execute it) and return sentences with location references."""
    out: List[Sentence] = []
    meta: Dict[str, Any] = {"kind": kind}
    try:
        if kind == "pdf":
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                raise PolicyInputError("Encrypted PDFs are not accepted.")
            meta["pages"] = len(reader.pages)
            for pno, page in enumerate(reader.pages, start=1):
                for s in _split(page.extract_text() or ""):
                    out.append(Sentence(s, f"page {pno}", len(out)))
        else:
            import docx  # python-docx

            doc = docx.Document(io.BytesIO(data))
            # headings/titles name a topic, they do not state a requirement
            paras = ["" if str(getattr(p.style, "name", "") or "").lower().startswith(("heading", "title")) else p.text
                     for p in doc.paragraphs]  # blank keeps the true paragraph number
            for t in doc.tables:  # policy tables count too
                for row in t.rows:
                    paras.append(" | ".join(c.text.strip() for c in row.cells if c.text.strip()))
            meta["paragraphs"] = len(paras)
            for pno, ptxt in enumerate(paras, start=1):
                for s in _split(ptxt):
                    out.append(Sentence(s, f"paragraph {pno}", len(out)))
    except PolicyInputError:
        raise
    except Exception as exc:  # malformed file
        raise PolicyInputError(f"Could not read the {kind.upper()} document: {type(exc).__name__}: {exc}") from exc
    meta["sentences"] = len(out)
    return out, meta


# --------------------------------------------------------------------------------------------- patterns
_NUM_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "twenty": 20, "thirty": 30, "sixty": 60, "ninety": 90,
}
NUM = r"(\d{1,4}|" + "|".join(_NUM_WORDS) + r")(?:\s*\(\d{1,4}\))?"


def _num(tok: str) -> int:
    tok = tok.lower().strip()
    return int(tok) if tok.isdigit() else _NUM_WORDS[tok]


_UNIT_DAYS = {"day": 1, "days": 1, "week": 7, "weeks": 7, "month": 30, "months": 30, "year": 365, "years": 365,
              "hour": 1 / 24, "hours": 1 / 24}
_PERIOD_WORDS = {"daily": 1, "nightly": 1, "every day": 1, "weekly": 7, "every week": 7, "monthly": 30,
                 "every month": 30, "quarterly": 90, "every quarter": 90, "annually": 365, "yearly": 365,
                 "every year": 365, "semi-annually": 182, "twice a year": 182, "hourly": 1 / 24}


def _days(n: int, unit: str) -> float:
    return n * _UNIT_DAYS[unit.lower()]


def _period(text: str) -> Optional[Tuple[float, str]]:
    m = re.search(r"\bevery\s+" + NUM + r"\s+(hours?|days?|weeks?|months?|years?)\b", text, re.I)
    if m:
        n = _num(m.group(1))
        return _days(n, m.group(2)), f"every {n} {m.group(2).lower()}"
    m = re.search(r"\bat least (?:once )?every\s+(day|week|month|quarter|year)\b", text, re.I)
    if m:
        w = "every " + m.group(1).lower()
        return _PERIOD_WORDS[w], w
    for w in sorted(_PERIOD_WORDS, key=len, reverse=True):
        if re.search(r"\b" + re.escape(w) + r"\b", text, re.I):
            return _PERIOD_WORDS[w], w
    return None


def _clean_days(v: float) -> float:
    return round(v, 3) if v < 1 else (int(v) if float(v).is_integer() else round(v, 1))


Matcher = Callable[[str], Optional[Dict[str, Any]]]


def _m_password_min_length(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\bpass(word|phrase)s?\b", t, re.I):
        return None
    m = (re.search(r"(?:at least|minimum(?: length)? of|minimum of|no (?:fewer|less) than|not (?:be )?(?:fewer|less) than|"
                   r"a minimum length of|minimum length is|minimum length:)\s*" + NUM + r"\s*(?:characters|chars)\b", t, re.I)
         or re.search(r"\bminimum (?:password )?length\b[^.]{0,30}?\b" + NUM + r"\b", t, re.I)
         or re.search(NUM + r"\s*(?:or more|\+)\s*characters\b", t, re.I)
         or re.search(r"\b" + NUM + r"[- ]character(?:s)? (?:minimum|long|or longer)\b", t, re.I))
    if not m:
        return None
    return {"parameter": "password.min_length", "operator": ">=", "value": _num(m.group(1)), "unit": "characters",
            "pattern": "password + 'at least / minimum N characters'"}


def _m_password_max_age(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\bpass(word|phrase)s?\b", t, re.I):
        return None
    m = (re.search(r"(?:expire|expiry|changed|rotated|reset|renewed)\w*[^.]{0,40}?\b(?:every|after|within|at least every|"
                   r"no longer than|at most)\s+" + NUM + r"\s+(days?|weeks?|months?|years?)\b", t, re.I)
         or re.search(r"\bmaximum (?:password )?age\b[^.]{0,30}?\b" + NUM + r"\s+(days?|weeks?|months?)\b", t, re.I)
         or re.search(r"\b(?:valid|lifetime)\b[^.]{0,30}?\b(?:for )?(?:no more than|at most|maximum of|up to)\s+" + NUM
                      + r"\s+(days?|weeks?|months?)\b", t, re.I))
    if not m:
        return None
    n, unit = _num(m.group(1)), m.group(2)
    return {"parameter": "password.max_age_days", "operator": "<=", "value": _clean_days(_days(n, unit)), "unit": "days",
            "pattern": f"password + expire/change every|after N {unit}"}


def _m_lockout(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\block(?:ed|s)?\b|\blockout\b|\bdisabled\b|\bsuspended\b", t, re.I):
        return None
    m = (re.search(r"\bafter\s+(?:no more than\s+|at most\s+)?" + NUM + r"\s+(?:consecutive\s+)?(?:failed|unsuccessful|invalid|incorrect|wrong)\b", t, re.I)
         or re.search(r"\b" + NUM + r"\s+(?:consecutive\s+)?(?:failed|unsuccessful|invalid|incorrect)\s+(?:log(?:in|on)|sign[- ]in|authentication|password)?\s*attempts\b", t, re.I)
         or re.search(r"\block(?:out)? threshold\b[^.]{0,20}?\b" + NUM + r"\b", t, re.I))
    if not m:
        return None
    return {"parameter": "account.lockout_threshold", "operator": "<=", "value": _num(m.group(1)), "unit": "failed attempts",
            "pattern": "lock out after N failed attempts"}


def _m_mfa(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(multi[- ]?factor|two[- ]factor|2fa|mfa|second factor|one[- ]time (?:code|password))\b", t, re.I):
        return None
    tl = t.lower()
    scopes = []
    if re.search(r"\b(remote|vpn|external|internet|outside|web[- ]based|webmail|portal)\b", tl):
        scopes.append("remote")
    if re.search(r"\b(admin\w*|privileged|root|elevated)\b", tl):
        scopes.append("admin")
    if re.search(r"\b(all (?:users|staff|employees|accounts|personnel)|every (?:user|account)|everyone|all access)\b", tl):
        scopes = ["all"]
    scope = "all" if "all" in scopes else ("+".join(sorted(set(scopes))) if scopes else "all")
    return {"parameter": "mfa.required", "operator": "==", "value": True, "unit": "", "scope": scope,
            "scope_assumed": not scopes, "pattern": "MFA/2FA term (+ scope words remote/admin/all)"}


def _m_log_retention(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(logs?|audit (?:trails?|records?|logs?)|event (?:data|records?)|security events?)\b", t, re.I):
        return None
    m = re.search(r"\b(?:retain\w*|kept|keep|stored?|preserved?|archived?|maintained?|retention)\b[^.]{0,50}?\b"
                  r"(?:for\s+)?(?:at least|a minimum of|minimum of|no less than|not less than|of)?\s*" + NUM
                  + r"\s+(days?|weeks?|months?|years?)\b", t, re.I)
    if not m:
        return None
    n, unit = _num(m.group(1)), m.group(2)
    return {"parameter": "logs.retention_days", "operator": ">=", "value": _clean_days(_days(n, unit)), "unit": "days",
            "pattern": f"logs + retained for (at least) N {unit}"}


def _m_backup_frequency(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\bback(?:ed)?[- ]?ups?\b|\bbacked up\b|\bsnapshots?\b", t, re.I):
        return None
    p = _period(t)
    if not p:
        return None
    return {"parameter": "backup.frequency_days", "operator": "<=", "value": _clean_days(p[0]), "unit": "days between backups",
            "pattern": f"backup + frequency word '{p[1]}'"}


def _m_backup_offsite(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\bback(?:ed)?[- ]?ups?\b|\bbacked up\b|\bsnapshots?\b|\bcop(?:y|ies)\b", t, re.I):
        return None
    if not re.search(r"\b(off[- ]?site|off[- ]?host|offline cop|separate (?:physical )?(?:location|site|device|host)|"
                     r"cloud storage|geographically separate|different (?:location|site|building)|remote location)\b", t, re.I):
        return None
    return {"parameter": "backup.offsite", "operator": "==", "value": True, "unit": "",
            "pattern": "backup + off-site / separate location"}


def _m_tls(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(tls|https|ssl|encrypt\w*)\b", t, re.I):
        return None
    if not re.search(r"\b(tls|https|in transit|over (?:the )?network|over public|transmitted|transmission|between (?:systems|services))\b", t, re.I):
        return None
    m = re.search(r"\btls\s*(?:v(?:ersion)?\s*)?(1\.[0-3])\b", t, re.I)
    if m:
        return {"parameter": "encryption.in_transit", "operator": ">=", "value": float(m.group(1)), "unit": "TLS version",
                "pattern": "encryption in transit + TLS version"}
    return {"parameter": "encryption.in_transit", "operator": "==", "value": True, "unit": "",
            "pattern": "encryption in transit (TLS/HTTPS)"}


def _m_session_timeout(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(sessions?|screens?|workstations?|desktops?|terminals?|consoles?|idle|inactiv\w+)\b", t, re.I):
        return None
    m = re.search(r"\b(?:after|within|exceeding|more than|beyond|of)\s+(?:no more than\s+|at most\s+)?" + NUM
                  + r"\s+(minutes?|mins?|hours?)\b", t, re.I)
    if not m or not re.search(r"\b(lock\w*|time[sd]?[- ]?out|terminat\w+|log(?:ged)?[- ]?(?:out|off)|expire\w*|disconnect\w*)\b", t, re.I):
        return None
    n, unit = _num(m.group(1)), m.group(2).lower()
    minutes = n * 60 if unit.startswith("hour") else n
    return {"parameter": "session.idle_timeout_minutes", "operator": "<=", "value": minutes, "unit": "minutes",
            "pattern": "session/screen lock|timeout after N minutes"}


def _m_access_review(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(access|accounts?|rights|permissions|privileges?|entitlements)\b", t, re.I):
        return None
    if not re.search(r"\b(review\w*|recertif\w+|re-?validat\w+|audit\w*)\b", t, re.I):
        return None
    p = _period(t)
    if not p:
        return None
    priv = bool(re.search(r"\b(privileged|admin\w*|elevated|root)\b", t, re.I))
    return {"parameter": "access_review.period_days", "operator": "<=", "value": _clean_days(p[0]), "unit": "days between reviews",
            "scope": "privileged" if priv else "all", "pattern": f"access + review + period '{p[1]}'"}


def _m_patching(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(patch\w*|updates?|vulnerabilit\w+|fix\w*)\b", t, re.I):
        return None
    if not re.search(r"\b(critical|high[- ]severity|high[- ]risk|security)\b", t, re.I):
        return None
    m = re.search(r"\bwithin\s+" + NUM + r"\s+(?:calendar\s+|working\s+|business\s+)?(days?|weeks?|hours?)\b", t, re.I)
    if not m:
        return None
    n, unit = _num(m.group(1)), m.group(2)
    return {"parameter": "patching.critical_days", "operator": "<=", "value": _clean_days(_days(n, unit)), "unit": "days",
            "pattern": "critical/security patches applied within N days"}


def _m_removable(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(usb|removable (?:media|storage|drives?|devices?)|flash drives?|memory sticks?|external (?:drives?|storage))\b", t, re.I):
        return None
    if not re.search(r"\b(prohibit\w*|block\w*|disabl\w*|not (?:be )?(?:permitted|allowed|used)|must not|shall not|restrict\w*|forbidden|banned)\b", t, re.I):
        return None
    return {"parameter": "removable_media.blocked", "operator": "==", "value": True, "unit": "",
            "pattern": "USB/removable media + prohibited/blocked/disabled"}


def _m_antivirus(t: str) -> Optional[Dict[str, Any]]:
    if not re.search(r"\b(anti[- ]?virus|anti[- ]?malware|malware protection|endpoint (?:detection|protection|security)|edr|xdr)\b", t, re.I):
        return None
    return {"parameter": "antivirus.enabled", "operator": "==", "value": True, "unit": "",
            "pattern": "antivirus / anti-malware / EDR term"}


MATCHERS: List[Matcher] = [
    _m_password_min_length, _m_password_max_age, _m_lockout, _m_mfa, _m_log_retention, _m_backup_offsite,
    _m_backup_frequency, _m_tls, _m_session_timeout, _m_access_review, _m_patching, _m_removable, _m_antivirus,
]


def _confidence(hit: Dict[str, Any], is_requirement: bool) -> float:
    c = 0.9
    if not is_requirement:
        c -= 0.2  # descriptive sentence, not phrased as a requirement
    if hit.get("scope_assumed"):
        c -= 0.1  # MFA scope not stated, 'all' assumed
    return round(max(0.3, c), 2)


def extract_rules(sentences: List[Sentence]) -> List[Dict[str, Any]]:
    """Return proposed rule dicts (without ids/status; the store adds those)."""
    rules: List[Dict[str, Any]] = []
    for s in sentences:
        if len(s.text.split()) < 4:  # fragments / PDF headings: too short to be a requirement
            continue
        is_req = bool(REQUIREMENT_RE.search(s.text))
        hits = []
        for fn in MATCHERS:
            hit = fn(s.text)
            if hit:
                hits.append(hit)
        # one sentence may hold several rules (e.g. lockout + password length); keep each parameter once
        seen = set()
        for hit in hits:
            p = hit["parameter"]
            if p in seen:
                continue
            seen.add(p)
            rules.append({
                "category": CATEGORY[p],
                "parameter": p,
                "operator": hit["operator"],
                "value": hit["value"],
                "unit": hit.get("unit", ""),
                "scope": hit.get("scope"),
                "source_text": s.text[:600],
                "location": s.location,
                "confidence": _confidence(hit, is_req),
                "extraction": {"method": "pattern", "pattern": hit.get("pattern"), "requirement_wording": is_req},
                "mapping": MAPPING.get(p, {"nist_csf": [], "iso27001": []}),
                "evidence_source": EVIDENCE_SOURCE.get(p, "manual"),
            })
        if not hits and is_req:
            rules.append({
                "category": "Manual review",
                "parameter": "manual",
                "operator": "manual",
                "value": None,
                "unit": "",
                "scope": None,
                "source_text": s.text[:600],
                "location": s.location,
                "confidence": 0.5,
                "extraction": {"method": "requirement-wording", "pattern": "must/shall/required with no measurable pattern",
                               "requirement_wording": True},
                "mapping": {"nist_csf": [], "iso27001": []},
                "evidence_source": "manual",
            })
    return rules
