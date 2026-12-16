"""Rule store for the Policy Compliance Module (JSON file + append-only audit log).

- One JSON store (data/policy_store.json) holds uploaded documents and their rules; the newest upload is
  the "active" policy. Writes are atomic (temp file + replace) and serialised with a lock.
- Rule lifecycle: proposed -> confirmed | edited | rejected (a confirmed/edited rule can be re-edited or
  rejected; a rejected one can be confirmed again). Only confirmed/edited rules are evaluated.
- Every change appends to the rule's own history AND to data/policy_audit.jsonl with the analyst identity
  taken from the authenticated token (never from request text). Document bytes are stored under
  data/uploads/<sha256>.<ext> for traceability; nothing is ever executed.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import extractor as X

MODULE_ROOT = Path(__file__).resolve().parents[1]
STATUSES = ("proposed", "confirmed", "edited", "rejected")
ACTIONS = ("confirm", "edit", "reject")
OPERATORS = (">=", "<=", "==", "manual")
SCOPES = ("all", "remote", "admin", "admin+remote", "privileged")
_LOCK = threading.RLock()


def default_data_dir() -> Path:
    return Path(os.environ.get("SENTINEL_POLICY_DATA", str(MODULE_ROOT / "data")))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PolicyStore:
    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.dir = Path(data_dir or default_data_dir())
        self.path = self.dir / "policy_store.json"
        self.audit_path = self.dir / "policy_audit.jsonl"
        self.results_path = self.dir / "policy_results.json"

    # ------------------------------------------------------------------ io
    def load(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("documents", [])
                data.setdefault("rules", [])
                return data
        except FileNotFoundError:
            pass
        except Exception as exc:
            raise RuntimeError(f"policy store is unreadable: {exc}") from exc
        return {"schema": "sentinel-policy-store-v1", "active_document_id": None, "documents": [], "rules": []}

    def _save(self, data: Dict[str, Any]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        os.replace(tmp, self.path)

    def audit(self, **fields: Any) -> Dict[str, Any]:
        row = {"ts_utc": _now()}
        for k, v in fields.items():
            row[k] = str(v)[:300] if isinstance(v, str) else v
        self.dir.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, default=str) + "\n")
        return row

    # ------------------------------------------------------------------ upload
    def ingest(self, filename: str, data: bytes, analyst: str, sample: bool = False) -> Dict[str, Any]:
        """Validate, parse and extract a policy document; it becomes the active policy.

        sample=True marks the bundled DEMO policy (an invented organisation): the dashboard labels its rules and
        any evaluation of it as SAMPLE / DEMO, so it is never mistaken for the user's own policy."""
        kind = X.check_upload(filename, data)
        sha = hashlib.sha256(data).hexdigest()
        sentences, meta = X.extract_sentences(kind, data)
        proposed = X.extract_rules(sentences)
        with _LOCK:
            store = self.load()
            existing = next((d for d in store["documents"] if d["sha256"] == sha), None)
            if existing:  # same bytes again: keep the reviewed rules, just re-activate
                store["active_document_id"] = existing["id"]
                existing["sample"] = bool(sample)
                self._save(store)
                self.audit(event="policy_upload", result="duplicate_reactivated", analyst=analyst,
                           document_id=existing["id"], sha256=sha, filename=Path(filename).name, sample=bool(sample))
                return {"document": existing, "duplicate": True,
                        "rules": [r for r in store["rules"] if r["document_id"] == existing["id"]]}
            doc_id = f"DOC-{sha[:10]}"
            safe_name = Path(str(filename)).name[:120]
            (self.dir / "uploads").mkdir(parents=True, exist_ok=True)
            (self.dir / "uploads" / f"{sha}.{kind}").write_bytes(data)
            doc = {"id": doc_id, "filename": safe_name, "kind": kind, "sha256": sha, "bytes": len(data),
                   "uploaded_utc": _now(), "uploaded_by": analyst, "sample": bool(sample),
                   **{k: v for k, v in meta.items() if k != "kind"},
                   "rules_proposed": len(proposed),
                   "measurable_rules": sum(1 for r in proposed if r["parameter"] != "manual"),
                   "manual_rules": sum(1 for r in proposed if r["parameter"] == "manual")}
            rules = []
            for i, r in enumerate(proposed, start=1):
                rule = {"id": f"{doc_id}-R{i:03d}", "document_id": doc_id, **r, "status": "proposed",
                        "history": [{"ts_utc": _now(), "action": "proposed", "by": "extractor",
                                     "detail": r["extraction"]["pattern"]}]}
                rules.append(rule)
            store["documents"].append(doc)
            store["rules"].extend(rules)
            store["active_document_id"] = doc_id
            self._save(store)
        self.audit(event="policy_upload", result="success", analyst=analyst, document_id=doc_id, sha256=sha,
                   filename=safe_name, rules_proposed=len(rules), sample=bool(sample))
        return {"document": doc, "duplicate": False, "rules": rules}

    # ------------------------------------------------------------------ read
    def active(self) -> Dict[str, Any]:
        store = self.load()
        did = store.get("active_document_id")
        doc = next((d for d in store["documents"] if d["id"] == did), None)
        rules = [r for r in store["rules"] if r["document_id"] == did] if did else []
        counts = {s: sum(1 for r in rules if r["status"] == s) for s in STATUSES}
        return {"document": doc, "rules": rules, "counts": counts, "sample": bool(doc and doc.get("sample"))}

    # ------------------------------------------------------------------ review
    def review(self, rule_id: str, action: str, analyst: str, changes: Optional[Dict[str, Any]] = None,
               note: str = "") -> Dict[str, Any]:
        action = str(action or "").lower().strip()
        if action not in ACTIONS:
            raise ValueError(f"action must be one of {', '.join(ACTIONS)}")
        changes = changes or {}
        with _LOCK:
            store = self.load()
            rule = next((r for r in store["rules"] if r["id"] == rule_id), None)
            if rule is None:
                raise KeyError(rule_id)
            before = {k: rule.get(k) for k in ("status", "operator", "value", "unit", "scope")}
            if action == "confirm":
                rule["status"] = "confirmed"
            elif action == "reject":
                rule["status"] = "rejected"
            else:
                allowed = {}
                if "operator" in changes:
                    op = str(changes["operator"])
                    if op not in OPERATORS:
                        raise ValueError(f"operator must be one of {', '.join(OPERATORS)}")
                    allowed["operator"] = op
                if "value" in changes:
                    v = changes["value"]
                    if isinstance(v, str):
                        vs = v.strip().lower()
                        if vs in ("true", "yes", "required"):
                            v = True
                        elif vs in ("false", "no"):
                            v = False
                        else:
                            try:
                                v = float(vs) if "." in vs else int(vs)
                            except ValueError as exc:
                                raise ValueError("value must be a number or true/false") from exc
                    if not isinstance(v, (int, float, bool)) or (isinstance(v, (int, float)) and not isinstance(v, bool) and v < 0):
                        raise ValueError("value must be a non-negative number or true/false")
                    allowed["value"] = v
                if "unit" in changes:
                    allowed["unit"] = str(changes["unit"])[:40]
                if "scope" in changes and changes["scope"] not in (None, ""):
                    sc = str(changes["scope"])
                    if sc not in SCOPES:
                        raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
                    allowed["scope"] = sc
                if not allowed:
                    raise ValueError("edit needs at least one of operator, value, unit, scope")
                rule.update(allowed)
                rule["status"] = "edited"
            after = {k: rule.get(k) for k in ("status", "operator", "value", "unit", "scope")}
            entry = {"ts_utc": _now(), "action": action, "by": analyst, "before": before, "after": after,
                     "note": str(note or "")[:300]}
            rule.setdefault("history", []).append(entry)
            self._save(store)
        self.audit(event="policy_rule_review", result="success", analyst=analyst, rule_id=rule_id, action=action,
                   before=before, after=after, note=str(note or "")[:300])
        return rule

    # ------------------------------------------------------------------ results
    def save_results(self, results: Dict[str, Any]) -> None:
        with _LOCK:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self.results_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
            os.replace(tmp, self.results_path)

    def load_results(self) -> Optional[Dict[str, Any]]:
        try:
            return json.loads(self.results_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def results_for_active(self) -> Optional[Dict[str, Any]]:
        """The saved evaluation, only if it belongs to the active policy (never show results of another document)."""
        res = self.load_results()
        act = self.active()
        if not res or not act["document"]:
            return None
        if ((res.get("document") or {}).get("id")) != act["document"]["id"]:
            return None
        res["sample"] = act["sample"]
        return res
