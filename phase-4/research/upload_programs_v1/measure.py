"""Replay of stored 4663 events with rules 2.7.   python measure.py   -> results.json (counts only, no file or user names)"""
import json
import os
import socket
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import bait_files as bf  # noqa: E402
import slow_theft_job as job  # noqa: E402
import upload_programs as up  # noqa: E402

START = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
TESTS = HERE.parent / "slow_theft_v1" / "announced_tests.json"
LIVE = HERE / "live_test.json"


def main():
    tests = [tuple(datetime.fromisoformat(x) for x in t["utc"]) for t in json.loads(TESTS.read_text(encoding="utf-8"))]
    now, host = datetime.now(timezone.utc), socket.gethostname()
    end = min(now, datetime.fromisoformat(json.loads(LIVE.read_text(encoding="utf-8"))["announced_utc"])) if LIVE.exists() else now
    auth, ca = job.pipe.resolve_es_auth_and_ca(job.pipe.find_phase1_dir(None))
    folders = job.watched_folders()
    hits, complete = job.pipe.fetch_all_events(job.ES, job._file_filters(host, folders), START.isoformat(), end.isoformat(), auth, ca, fields=job.CMD_FIELDS)
    events = [h["_source"] for h in hits]
    acc = bf.accesses(events, folders, lambda e: job.pipe.event_actor(e, "local-operator"))
    out = {"until_utc": end.isoformat(timespec="seconds"), "events_4663": len(events), "all_read": complete,
           "without_program_name": sum(not e["winlog"]["event_data"].get("ProcessName") for e in events)}
    for name, want in (("announced_tests", True), ("all_other_time", False)):
        part = [a for a in acc if a.kind == "read" and any(x <= a.when < y for x, y in tests) == want]
        out[name] = {"protected_reads_by_program": dict(Counter(a.program.rsplit("\\", 1)[-1] for a in part)),
                     "alerts_2_7": len(up.judge(part, up.load_groups(), bf.load_baits(), os.path.isdir))}
    (HERE / "results.json").write_text(json.dumps({"replay": out}, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
