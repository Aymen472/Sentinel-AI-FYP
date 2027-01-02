"""How many unsigned programs started for the first time per day on this PC (4688 history)? Upper bound for the connect rule: starting is
not connecting. In: programs (path, n, first, last) and their signature status today. Out: counts only, no paths of the user's files."""
import collections
import json
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import new_programs as N  # noqa: E402

START, LEARN, TZ = date(2026, 12, 7), 7, timezone(timedelta(hours=5))


def main(progs: str, sigs: str) -> None:
    first = {p["path"]: datetime.fromisoformat(p["first"].replace("Z", "+00:00")).astimezone(TZ).date() for p in json.load(open(progs))}
    status = {s["path"]: s["status"] for s in json.load(open(sigs, encoding="utf-8-sig"))}
    days = collections.defaultdict(collections.Counter)
    shown = collections.defaultdict(list)
    for p, d in first.items():
        if d >= START + timedelta(days=LEARN):
            v = N.verdict(p, status[p])
            if v in ("unsigned", "damaged", "gone"):
                days[d.isoformat()][v] += 1
                shown[v].append((d.isoformat(), p))
    n = (max(first.values()) - START).days + 1 - LEARN
    total = sum(days.values(), collections.Counter())
    out = {"programs": len(first), "status_today": dict(collections.Counter(status.values())), "learning_days": LEARN, "days_counted": n,
           "new_after_learning": dict(total), "days_with_at_least_one_unsigned": sum(c["unsigned"] + c["damaged"] > 0 for c in days.values()),
           "per_day": {d: dict(c) for d, c in sorted(days.items())}}
    Path(__file__).with_name("history_count.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out))
    for v, xs in shown.items():
        print("==", v)
        for d, p in sorted(xs):
            print(d, p)


if __name__ == "__main__":
    main(*sys.argv[1:3])
