"""Compliance retrieval (the "R" of RAG) over Sentinel-AI's own compliance knowledge.

Corpus (read-only, local files):
  * the official NIST CSF 2.0 Core (NIST CSWP 29, Feb 2024, Appendix A: 6 Functions, 22 Categories, 106 Subcategories),
    parsed from the public-domain NIST PDF into docs/standards/nist_csf_2_0_core.json (wording unchanged, PDF SHA-256 kept),
  * Phase 5 audit results (one chunk per control: status, evidence, evidence file, remediation, reviewer),
  * Phase 5 policy documents (docs/policies/*.md, one chunk per "##" section),
  * Phase 5 evidence files (docs/evidence/*.json),
  * the Phase 5 technical report (methodology sections).

Retrieval is Okapi BM25 (pure Python, deterministic, explainable: every hit shows its score and file), with a
strong boost when the question names a control ID such as PR.AA-03 or A.8.13. ISO/IEC 27001:2022 is copyrighted by
ISO/IEC, so its text is NOT in the corpus: only the Annex A control numbers and short titles already used by Phase 5.
"""
from __future__ import annotations

import csv
import json
import math
import os
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

CONTROL_RE = re.compile(r"\b(?:[A-Z]{2}\.[A-Z]{2}-\d{2}|A\.\d{1,2}\.\d{1,2})\b")
TOKEN_RE = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
STOP = set("the a an and or of to in on for is are be by with as at from that this it its was were has have not no "
           "what why how which who our we us you your do does did can kya hai hain ka ki ke ko se mein aur".split())
_LOCK = threading.Lock()
_INDEX: Optional["BM25Index"] = None


def tokens(text: str) -> List[str]:
    out = []
    for t in TOKEN_RE.findall(text.lower()):
        if t in STOP or len(t) < 2:
            continue
        out.append(t)
        if "-" in t or "." in t:  # also index the parts: "pr.aa-03" -> "pr", "aa", "03"
            out += [p for p in re.split(r"[.\-]", t) if len(p) >= 2 and p not in STOP]
    return out


def _phase5_root() -> Optional[Path]:
    here = Path(__file__).resolve()
    for c in (Path(os.environ.get("SENTINEL_PHASE5_ROOT", "")), Path("/app/external/phase-5"), here.parents[2] / "phase-5"):
        if str(c) not in ("", ".") and c.exists():
            return c
    return None


def load_nist_core(root: Optional[Path]) -> Optional[Dict[str, Any]]:
    p = (root / "docs" / "standards" / "nist_csf_2_0_core.json") if root else None
    try:
        return json.loads(p.read_text(encoding="utf-8")) if p and p.exists() else None
    except ValueError:
        return None


def build_corpus(root: Optional[Path] = None) -> List[Dict[str, Any]]:
    root = root or _phase5_root()
    chunks: List[Dict[str, Any]] = []
    if root is None:
        return chunks
    nist = load_nist_core(root)
    official = {x["id"]: x for x in (nist or {}).get("subcategories", [])}
    if nist:
        src = "phase-5/docs/standards/nist_csf_2_0_core.json (NIST CSWP 29)"
        for code, c in nist.get("categories", {}).items():
            fn = nist["functions"].get(c["function"], {})
            chunks.append({"source": src, "title": f"NIST CSF 2.0 (official) category {code} {c['name']}",
                           "text": f"{code} {c['name']} (Function {fn.get('name')}): {c['description']}. Subcategories: "
                                   + "; ".join(f"{x['id']} {x['text']}" for x in nist["subcategories"] if x["category"] == code)})
        for x in nist["subcategories"]:
            c = nist["categories"].get(x["category"], {})
            chunks.append({"source": src, "title": f"NIST CSF 2.0 (official) {x['id']}",
                           "text": f"{x['id']}: {x['text']}. Category {x['category']} {c.get('name')}: {c.get('description')}."})
    res = root / "reports" / "compliance_audit_results.csv"
    if res.exists():
        with res.open(encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                text = (f"{r.get('control_id')} {r.get('control')} ({r.get('framework')}, function {r.get('function')}). "
                        f"Audit status: {r.get('status')}. Severity: {r.get('severity')}. Assessment: {r.get('assessment_mode')}, "
                        f"source {r.get('source')}. Evidence: {r.get('evidence_summary')} Evidence file: {r.get('evidence_ref') or '-'} "
                        f"(verified: {r.get('evidence_verified')}). Remediation: {r.get('remediation')} "
                        f"Reviewed by {r.get('reviewed_by') or '-'} on {r.get('reviewed_date') or '-'}."
                        + (f" Official NIST CSF 2.0 wording of {r.get('control_id')}: {official[r.get('control_id')]['text']}."
                           if r.get("control_id") in official else ""))
                chunks.append({"source": "phase-5/reports/compliance_audit_results.csv",
                               "title": f"{r.get('control_id')} {r.get('control')} — audit result", "text": " ".join(text.split())})
    for md in sorted((root / "docs" / "policies").glob("*.md")) + [root / "PHASE_5_TECHNICAL_REPORT.md"]:
        if not md.exists():
            continue
        rel = str(md.relative_to(root.parent)).replace("\\", "/") if root.parent in md.parents else md.name
        doc_title, section, buf = md.stem, None, []

        def flush() -> None:
            body = " ".join(" ".join(buf).split())
            if section and len(body) > 40:
                chunks.append({"source": rel, "title": f"{doc_title} › {section}", "text": body[:2500]})

        for line in md.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("# "):
                doc_title = line[2:].strip()
            elif line.startswith("## "):
                flush()
                section, buf = line[3:].strip(), []
            elif line.startswith("| **") and section is None:
                # table-only documents (e.g. the access/physical checklist): one chunk per control row
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                label = cells[0].replace("*", "").replace("`", "")
                chunks.append({"source": rel, "title": f"{doc_title} › {label}",
                               "text": " ".join(" · ".join(cells).replace("*", "").split())[:2500]})
            else:
                buf.append(line.strip().strip("|").replace("|", " · "))
        flush()
    for ev in sorted((root / "docs" / "evidence").glob("*.json")):
        try:
            data = json.loads(ev.read_text(encoding="utf-8"))
        except ValueError:
            continue
        flat = json.dumps(data, ensure_ascii=False)
        chunks.append({"source": f"phase-5/docs/evidence/{ev.name}", "title": f"Evidence file {ev.stem}",
                       "text": " ".join(flat.replace('"', "").split())[:2500]})
    for i, c in enumerate(chunks):
        c["id"] = f"C{i + 1:03d}"
        c["controls"] = sorted(set(CONTROL_RE.findall(c["title"] + " " + c["text"])))
    return chunks


# Everyday and Roman Urdu words -> the words the standards and policies use (query side only; the corpus is unchanged).
SYNONYMS = {
    "mfa": ["multi-factor", "authentication"], "2fa": ["mfa", "multi-factor", "authentication"], "otp": ["mfa", "multi-factor"],
    "login": ["authentication", "identity", "access"], "parol": ["password"], "lafz": ["password"],
    "vendor": ["supplier", "third-party"], "vendors": ["suppliers", "supplier", "third-party"],
    "hack": ["incident", "attack"], "hacked": ["incident"], "hamla": ["attack", "incident"], "waqia": ["incident"],
    "zimmedar": ["responsible", "roles", "raci"], "zimmedari": ["responsibilities", "roles", "raci"],
    "wapis": ["recovery", "restore"], "bahal": ["recovery", "restore"], "nuqsan": ["impact"], "khatra": ["risk"], "khatre": ["risks", "risk"],
    "kamzori": ["vulnerabilities", "vulnerability"], "kamzoriyan": ["vulnerabilities"], "tarbiyat": ["training", "awareness"],
    "nigrani": ["monitoring", "monitored"], "mehfooz": ["protected", "protection"], "staff": ["personnel"], "employees": ["personnel"],
    "encrypt": ["encryption", "data-at-rest", "protected"], "logs": ["log", "logging"], "patch": ["vulnerabilities", "software", "maintained"],
    "asset": ["assets", "inventories"], "inventory": ["inventories", "assets"], "restore": ["recovery", "restoration", "backup"],
}


def expand(q: List[str]) -> List[str]:
    extra = [s for t in q for w in SYNONYMS.get(t, []) for s in tokens(w)]
    return q + [t for t in dict.fromkeys(extra) if t not in q]


class BM25Index:
    def __init__(self, chunks: List[Dict[str, Any]], k1: float = 1.5, b: float = 0.75) -> None:
        self.chunks, self.k1, self.b = chunks, k1, b
        self.docs = [Counter(tokens(c["title"] + " " + c["title"] + " " + c["text"])) for c in chunks]
        self.lens = [sum(d.values()) for d in self.docs]
        self.avg = (sum(self.lens) / len(self.lens)) if self.lens else 1.0
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int = 4) -> List[Dict[str, Any]]:
        q = expand(tokens(query))
        ids = set(CONTROL_RE.findall(query.upper()))
        scored = []
        for i, d in enumerate(self.docs):
            s = 0.0
            for t in q:
                if t in d:
                    tf = d[t]
                    s += self.idf.get(t, 0) * tf * (self.k1 + 1) / (tf + self.k1 * (1 - self.b + self.b * self.lens[i] / self.avg))
            if ids and ids & set(self.chunks[i]["controls"]):
                s += 10.0 + (5.0 if any(x in self.chunks[i]["title"] for x in ids) else 0.0)
            if s > 0:
                scored.append((s, i))
        scored.sort(key=lambda x: -x[0])
        return [{**self.chunks[i], "score": round(s, 2)} for s, i in scored[:k]]


def index() -> BM25Index:
    global _INDEX
    with _LOCK:
        if _INDEX is None:
            _INDEX = BM25Index(build_corpus())
        return _INDEX


def snippet(text: str, query: str, width: int = 420) -> str:
    """The part of a chunk around the first matching control ID / query word."""
    low = text.lower()
    keys = [x.lower() for x in CONTROL_RE.findall(query.upper())] + [t for t in tokens(query) if len(t) > 3]
    pos = min([low.find(k) for k in keys if low.find(k) >= 0] or [0])
    start = max(0, pos - 80)
    out = text[start:start + width]
    return ("…" if start else "") + out.strip() + ("…" if start + width < len(text) else "")
