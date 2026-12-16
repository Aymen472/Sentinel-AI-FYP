"""Tests for the scheduled live insider job's window logic (no ES, no model). Plain runner: python this_file.py"""

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from live_insider_job import windows_for  # noqa: E402


def T(h, m):
    return datetime(2026, 12, 16, h, m, tzinfo=timezone.utc)


def test_early_in_hour_scores_previous_full_hour_and_current():
    assert windows_for(T(13, 5)) == [(T(12, 0), T(13, 0)), (T(13, 0), T(13, 5))]


def test_later_in_hour_scores_current_hour_only():
    assert windows_for(T(13, 40)) == [(T(13, 0), T(13, 40))]


def test_windows_are_aligned_so_ids_are_stable():
    # every window starts on the hour, so a user's document id (user + hour) is the same on each re-run
    for m in (0, 10, 20, 50):
        for s, e in windows_for(T(9, m)):
            assert s.minute == 0 and s.second == 0 and e > s


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
