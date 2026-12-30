"""Findings of replay.py -> attacks found, attacks missed and false alerts, per recording. Writes results.json.

An attack counts as found when a finding names both computers of the attack and overlaps its time (5 s tolerance).
Every other finding is listed as "outside". In normal recordings every finding is a false alert.
Attack times: lab = phase-4/research/lab_test_20261221/timeline.json (A5 packets are 299 s later than the attacker's clock,
measured on 21 Dec); CICIDS2017 = first and last labelled flow of each attack in the corrected label files.
"""
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LABELS = ROOT / "phase-2" / "sentinel-ai-ml" / "data" / "cicids2017_improved"
LAB = ROOT / "phase-4" / "research" / "lab_test_20261221" / "timeline.json"
PAD = 5.0
A5_SHIFT = 299.0


def seconds(text):
    t = datetime.fromisoformat(text)
    return t.replace(tzinfo=timezone.utc).timestamp()


def lab_attacks():
    d = json.loads(LAB.read_text(encoding="utf-8"))
    out = []
    for w in d["windows"]:
        if w["attack"]:
            shift = A5_SHIFT if w["name"].startswith("A5") else 0.0
            out.append({"attack": w["name"], "t0": seconds(w["start_utc"]) + shift, "t1": seconds(w["end_utc"]) + shift,
                        "pairs": {frozenset((d["attacker_ip"], d["victim_ip"]))}, "flows": None})
    return out


def cicids_attacks(day):
    cache = HERE / "out" / f"attacks_{day}.json"
    if not cache.exists():
        eps = {}
        with open(LABELS / f"{day}.csv", encoding="utf-8", errors="replace", newline="") as f:
            rows = csv.reader(f)
            head = [h.strip() for h in next(rows)]
            it, il, s, d = (head.index(c) for c in ("Timestamp", "Label", "Src IP", "Dst IP"))
            for r in rows:
                lab = r[il].replace(" - Attempted", "").strip()
                if lab.upper() == "BENIGN":
                    continue
                t = seconds(r[it].strip())
                e = eps.setdefault(lab, {"attack": lab, "t0": t, "t1": t, "pairs": set(), "flows": 0})
                e["t0"], e["t1"], e["flows"] = min(e["t0"], t), max(e["t1"], t), e["flows"] + 1
                e["pairs"].add((r[s], r[d]))
        cache.write_text(json.dumps([{**e, "pairs": sorted(e["pairs"])} for e in eps.values()]), encoding="utf-8")
    return [{**e, "pairs": {frozenset(p) for p in e["pairs"]}} for e in json.loads(cache.read_text(encoding="utf-8"))]


def names(f):
    """Pairs of computers a finding is about."""
    return {frozenset((s, d)) for s in [f["source_ip"], *f.get("sources", [])] for d in [f["destination_ip"], *f.get("targets", [])]}


def judge(name, attacks):
    r = json.loads((HERE / "out" / f"{name}.json").read_text(encoding="utf-8"))
    used, rows = set(), []
    for a in attacks:
        hit = [i for i, f in enumerate(r["findings"])
               if f["last"] >= a["t0"] - PAD and f["first"] <= a["t1"] + PAD and names(f) & a["pairs"]]
        used |= set(hit)
        fs = [r["findings"][i] for i in hit]
        rows.append({"attack": a["attack"], "labelled_flows": a["flows"], "found": bool(fs), "rules": dict(Counter(f["rule"] for f in fs)),
                     "first_finding_starts_s": round(min(f["first"] for f in fs) - a["t0"], 1) if fs else None,
                     "example": fs[0]["reason"] if fs else None})
    outside = [f for i, f in enumerate(r["findings"]) if i not in used]
    hours = (r["last"] - r["first"]) / 3600
    return {"recording": name, "packets": r["packets"], "hours": round(hours, 2), "replay_seconds": r["seconds"], "limits": r["limits"],
            "attacks": rows, "outside": len(outside), "outside_per_hour": round(len(outside) / hours, 2),
            "outside_by_rule": dict(Counter(f["rule"] for f in outside)),
            "outside_top": [[*k, n] for k, n in Counter((f["rule"], f["source_ip"], f["destination_ip"], f["destination_port"]) for f in outside).most_common(15)],
            "outside_examples": [f["reason"] for f in outside[:8]]}


if __name__ == "__main__":
    out = []
    for n in sys.argv[1:] or ["home", "lab", "monday", "tuesday", "wednesday", "thursday", "friday"]:
        if not (HERE / "out" / f"{n}.json").exists():
            print(n, "not replayed")
            continue
        j = judge(n, lab_attacks() if n == "lab" else [] if n in ("home", "monday") else cicids_attacks(n))
        out.append(j)
        print(f"## {n}: {j['packets']} packets, {j['hours']} h, outside attacks: {j['outside']} {j['outside_by_rule']}")
        for a in j["attacks"]:
            print("  ", "FOUND " if a["found"] else "MISSED", a["attack"], a["rules"], a["first_finding_starts_s"], a["example"] or "")
        for x in j["outside_top"]:
            print("   outside:", x)
        for x in j["outside_examples"]:
            print("     ", x)
    if not sys.argv[1:]:
        (HERE / "results.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
