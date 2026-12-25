"""Tests for the scheduled live insider job's window logic (no ES, no model). Plain runner: python this_file.py"""

import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import live_insider_job as J  # noqa: E402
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


def test_a_hung_step_is_ended_with_its_child_and_the_next_step_runs():
    with tempfile.TemporaryDirectory() as d:
        mark, log = Path(d) / "mark", Path(d) / "job.log"
        with mock.patch.object(J, "LOG", log):
            t0 = time.monotonic()
            code = f"import time; time.sleep(12); open(r'{mark}', 'w').close()"
            assert J._start("hung", ["-c", code], 3) == 1 and not mark.exists()
            assert J._start("next", ["-c", "print('fine')"], 120) == 0
            time.sleep(max(0, 14 - (time.monotonic() - t0)))
        assert not mark.exists()  # the real process is gone, not only the launcher
        text = log.read_text(encoding="utf-8")
        assert "hung rc=1" in text and "TimeoutExpired" in text and "next rc=0" in text and "fine" in text


def test_a_lock_of_a_dead_run_is_taken_over_and_a_living_one_is_respected():
    with tempfile.TemporaryDirectory() as d, mock.patch.object(J, "LOCK", Path(d) / "job.lock"):
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        J.LOCK.write_text(str(dead.pid))
        assert J._acquire_lock() and J.LOCK.read_text() == str(os.getpid())
        assert not J._acquire_lock()  # this process still runs


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
