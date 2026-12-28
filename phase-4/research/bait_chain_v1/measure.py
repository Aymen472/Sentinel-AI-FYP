"""Replay of stored events and the chance table.   python measure.py   -> results.json (counts only, no file or user names)

replay   every stored 4663 event since auditing was switched on: person reads of protected files. No bait file existed before
         28 Dec 2026, so these are occasions on which a bait file COULD have been opened, not hits. The chain rule is replayed as it is.
chance   calculation with random picking, not a measurement."""
import json
import socket
import sys
from datetime import datetime, timedelta, timezone
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import bait_files as bf  # noqa: E402
import slow_theft_job as job  # noqa: E402

START = datetime(2026, 12, 23, 15, 14, tzinfo=timezone.utc)
TESTS = HERE.parent / "slow_theft_v1" / "announced_tests.json"


def replay():
    tests = [tuple(datetime.fromisoformat(x) for x in t["utc"]) for t in json.loads(TESTS.read_text(encoding="utf-8"))]
    now, host = datetime.now(timezone.utc), socket.gethostname()
    auth, ca = job.pipe.resolve_es_auth_and_ca(job.pipe.find_phase1_dir(None))
    end = min((datetime.fromisoformat(b["from"]) for b in bf.load_baits()), default=now)  # before the first bait file
    acc, out = job.bait_accesses(START, end, host, auth, ca), {"until_utc": end.isoformat(timespec="seconds")}
    for name, want in (("announced_tests", True), ("all_other_time", False)):
        part = [a for a in acc if any(x <= a.when < y for x, y in tests) == want]
        reads = [a for a in part if a.kind == "read"]
        chain = bf.judge_chain(part)
        out[name] = {"events_read": len(reads), "different_files_per_hour": {k: v for k, v in sorted(per_hour(reads).items())},
                     "hours_with_reads": len(per_hour(reads)), "chain_alerts": len(chain),
                     "send_commands_near_reads": sum(a.kind == "command" for a in part), "usb_writes": sum(a.kind == "usb" for a in part)}
    return out


def per_hour(reads):
    t = {}
    for a in reads:
        t.setdefault(a.when.strftime("%Y-%m-%dT%HZ"), set()).add(a.name)
    return {k: len(bf._files_only(v)) for k, v in t.items() if bf._files_only(v)}


def chance():
    return [{"files_in_folder": n, "bait_files": k, "taken": m, "chance_pct": round(100 * (1 - comb(n - k, m) / comb(n, m)), 1)}
            for n, k in ((80, 5), (80, 10), (200, 5), (1000, 5)) for m in (1, 3, 5, 10, 20, 40)]


if __name__ == "__main__":
    res = {"replay": replay(), "chance": chance()}
    (HERE / "results.json").write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(res["replay"], indent=1))
    for r in res["chance"]:
        print(r)
