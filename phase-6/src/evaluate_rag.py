"""Retrieval check for the compliance search: is the right control or document among the first 1 / 3 / 5 results?

30 labelled questions (English and Roman Urdu, most without a control ID). "before" = plain BM25, "after" = with the query word list in
compliance_rag.SYNONYMS. The questions and the word list were written by the same team, so this is a development check,
not an independent benchmark. No model is used; it runs in seconds.
Usage: python src/evaluate_rag.py   -> reports/rag_evaluation.json
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import compliance_rag as R

QUESTIONS = [  # (question, any of these strings in the title or text of a hit counts as correct)
    ("Why is PR.AA-03 only partially compliant?", ["PR.AA-03"]),
    ("What does A.8.13 require and what is our status?", ["A.8.13"]),
    ("Do we use MFA for administrators?", ["PR.AA-03"]),
    ("Is 2FA enforced?", ["PR.AA-03"]),
    ("How are vendors checked for security?", ["GV.SC"]),
    ("Who is responsible for incident response?", ["RACI", "RS.MA-01", "Roles", "GV.RR-02"]),
    ("What is the RTO for restoring Elasticsearch?", ["RTO"]),
    ("Are backups created and tested?", ["PR.DS-11", "A.8.13"]),
    ("How do we find vulnerabilities?", ["ID.RA-01"]),
    ("Is data encrypted at rest?", ["PR.DS-01"]),
    ("Is data encrypted in transit?", ["PR.DS-02"]),
    ("Are network services monitored?", ["DE.CM-01"]),
    ("Do we train staff in security awareness?", ["PR.AT-01"]),
    ("Do we keep an asset inventory of hardware?", ["ID.AM-01"]),
    ("Are logs generated for monitoring?", ["PR.PS-04"]),
    ("How are software updates handled?", ["PR.PS-02"]),
    ("How do we recover after an attack?", ["RC.RP"]),
    ("How is the public told about recovery?", ["RC.CO-04"]),
    ("Who reviews the cybersecurity strategy?", ["GV.OV"]),
    ("How is physical access controlled?", ["PR.AA-06", "DE.CM-02", "A.7."]),
    ("parol ka qanoon kya hai?", ["password", "Password"]),
    ("backup ki policy kya hai?", ["PR.DS-11", "A.8.13", "ackup"]),
    ("kamzoriyan kaise dhoondte hain?", ["ID.RA-01"]),
    ("network ki nigrani kaise hoti hai?", ["DE.CM-01"]),
    ("staff ki tarbiyat hoti hai?", ["PR.AT-01"]),
    ("hamla ho jaye to zimmedar kaun hai?", ["RACI", "RS.MA", "GV.RR", "Roles"]),
    ("system wapis bahal kaise karte hain?", ["RC.RP"]),
    ("khatra kaise napa jata hai?", ["ID.RA", "GV.RM"]),
    ("vendor ka khatra kaun dekhta hai?", ["GV.SC"]),
    ("login ke liye MFA zaroori hai?", ["PR.AA-03"]),
]


def run() -> dict:
    ix = R.index()
    rows = []
    for q, want in QUESTIONS:
        hits = ix.search(q, k=5)
        rank = next((i + 1 for i, h in enumerate(hits) if any(w in h["title"] for w in want)), None) or \
            next((i + 1 for i, h in enumerate(hits) if any(w in h["text"] for w in want if w[:2].islower() or w in ("RTO", "RACI"))), None)
        rows.append({"question": q, "expected": want, "rank": rank, "top": hits[0]["title"] if hits else None})
    n = len(rows)
    at = lambda k: round(100 * sum(1 for r in rows if r["rank"] and r["rank"] <= k) / n, 1)
    return {"questions": n, "hit_at_1_pct": at(1), "hit_at_3_pct": at(3), "hit_at_5_pct": at(5),
            "mrr": round(sum(1 / r["rank"] for r in rows if r["rank"]) / n, 3), "rows": rows}


def main() -> int:
    with mock.patch.object(R, "expand", lambda q: q):
        before = run()
    after = run()
    rep = {"generated_utc": datetime.now(timezone.utc).isoformat(), "passages": len(R.index().chunks), "before": before, "after": after}
    (Path(__file__).resolve().parents[1] / "reports" / "rag_evaluation.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    for name in ("before", "after"):
        print(name, {k: v for k, v in rep[name].items() if k != "rows"})
    for r in after["rows"]:
        if r["rank"] is None or r["rank"] > 3:
            print("  weak:", r["question"], "->", r["rank"], "|", r["top"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
