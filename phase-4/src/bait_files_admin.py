"""Make, rotate and remove the bait files of rules 2.6. Run by the owner of the PC; needs no administrator rights.

  bait_files_admin.py create [--count 5]   write decoys into the first protected folder, at randomly chosen names
  bait_files_admin.py rotate               new decoys, then the old ones are removed
  bait_files_admin.py remove               remove all decoys
  bait_files_admin.py status               counts only
  bait_files_admin.py show                 print the paths (keep them private)

The paths are kept only in config/bait_files.local.json, which git ignores. A decoy is never opened for reading here, so the rule
stays quiet. A decoy whose size or time changed was edited by somebody: it is not deleted, only reported.
Content is invented: no person, company, password or key.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bait_files as bf  # noqa: E402
from data_theft_signals import watched_folders  # noqa: E402

WHAT = ["salary_review", "bonus_plan", "site_access_codes_overview", "tender_prices", "contract_terms", "audit_findings", "budget_draft", "staff_appraisals",
        "supplier_rates", "maintenance_costs", "pump_station_layout", "substation_checklist", "board_minutes", "risk_register", "insurance_claims",
        "network_diagram_notes", "pension_figures", "overtime_summary", "investment_options", "incident_costs", "vendor_ranking", "payroll_corrections"]
WHO = ["finance", "hr", "operations", "engineering", "management", "procurement", "legal", "planning", "north", "south", "region2", "plant_b"]
END = ["final", "v2", "v3", "draft", "signed", "internal", "copy", "rev1", "rev4", "approved"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_name(r: random.Random) -> str:
    parts = [r.choice(WHAT), r.choice(WHO), r.choice([str(r.randint(2021, 2026)), f"q{r.randint(1, 4)}_{r.randint(2022, 2026)}"]), r.choice(END)]
    if r.random() < 0.5:
        parts.pop(r.choice([1, 3]))
    return r.choice(["_", "-", " "]).join(parts).replace("_", r.choice(["_", " "])) + r.choice([".csv", ".txt"])


def content(r: random.Random) -> bytes:
    rows = [f"{r.choice('ABCDEFGH')}-{r.randint(100, 999)};{r.choice(WHO)};{r.randint(900, 98000)};{r.randint(1, 28):02d}.{r.randint(1, 12):02d}.{r.randint(2021, 2026)};"
            f"{r.choice(['open', 'closed', 'approved', 'pending', 'checked'])}" for _ in range(r.randint(25, 160))]
    return ("Item;Unit;Amount;Date;State\r\n" + "\r\n".join(rows) + "\r\n").encode()


def save(files: List[Dict[str, Any]]) -> None:
    tmp = bf.CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps({"_comment": "Bait files of rules 2.6. Private: do not publish or commit.", "files": files}, indent=1), encoding="utf-8")
    tmp.replace(bf.CONFIG)


def create(folder: Path, count: int, r: random.Random) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    while len(out) < count:
        p = folder / new_name(r)
        try:
            with open(p, "xb") as fh:  # x: never overwrites a file; write access only, so no read event is logged
                fh.write(content(r))
        except FileExistsError:
            continue
        t = time.time() - r.uniform(20, 400) * 86400
        os.utime(p, (t, t))
        s = p.stat()
        out.append({"path": str(p), "size": s.st_size, "mtime": int(s.st_mtime), "from": _now(), "to": None})
    return out


def remove(files: List[Dict[str, Any]]) -> Tuple[int, int, int]:
    """(removed, already gone, left because changed); entries stay in the list with an end time, so older reads are still judged"""
    done = gone = changed = 0
    for f in files:
        if f["to"]:
            continue
        p = Path(f["path"])
        try:
            s = p.stat()
        except FileNotFoundError:
            gone += 1
        else:
            if (s.st_size, int(s.st_mtime)) != (f["size"], f["mtime"]):
                changed += 1
                continue
            p.unlink()
            done += 1
        f["to"] = _now()
    return done, gone, changed


def state(files: List[Dict[str, Any]]) -> Dict[str, int]:
    active = [f for f in files if not f["to"]]
    return {"active": len(active), "missing_on_disk": sum(not Path(f["path"]).exists() for f in active), "retired": len(files) - len(active)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("what", choices=["create", "rotate", "remove", "status", "show"])
    ap.add_argument("--count", type=int, default=5)
    a = ap.parse_args()
    files, folders = bf.load_baits(), watched_folders()
    if a.what == "show":
        print("\n".join(f["path"] for f in files if not f["to"]) or "no bait files")
        return 0
    if a.what == "create" and state(files)["active"]:
        print("bait files exist already; use rotate")
        return 1
    out: Dict[str, Any] = {}
    if a.what in ("create", "rotate"):
        if not folders or not Path(folders[0]).is_dir():
            print("no protected folder found (config/watched_folders.json)")
            return 1
        old, new = list(files), create(Path(folders[0]).resolve(), a.count, random.SystemRandom())
        files += new
        save(files)  # first, so that a decoy on disk is always known to the rule
        out["created"] = len(new)
    if a.what in ("rotate", "remove"):
        out["removed"], out["already_gone"], out["left_because_changed"] = remove(old if a.what == "rotate" else files)
        save(files)
    print(json.dumps({**out, **state(files), "list": str(bf.CONFIG)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
