"""Candidate USB rules of research/usb_change_v1 against a slow, plain version. Plain runner: python this_file.py"""

import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "research" / "usb_change_v1"))
import rules as R  # noqa: E402


def test_z_values_equal_the_plain_definition():
    rng = random.Random(3)
    for _ in range(40):
        series = [(d, rng.choice([0, 0, 1, 2, 5])) for d in range(100, 260) if rng.random() < 0.7]
        want = []
        for d, x in series:
            past = [v for e, v in series if d - 6 - 56 <= e < d - 6]
            if d - 6 - series[0][0] >= 28 and len(past) >= 10:
                want.append((d, x, (x - statistics.mean(past)) / max(1.0, statistics.pstdev(past))))
        got = R.z_values(series)
        assert [g[:2] for g in got] == [w[:2] for w in want] and len(got) > 40
        assert all(abs(g[2] - w[2]) < 1e-9 for g, w in zip(got, want))


def test_change_adds_up_and_starts_again():
    assert R.change_days([(1, 5, 2.0), (2, 5, 2.0), (3, 5, 2.0)], 1.0, 2.0) == [2]
    assert R.change_days([(1, 5, 3.0), (2, 0, 9.0), (3, 1, 1.0)], 1.0, 2.0) == [1, 3]  # no alert on a day without a plug-in


def test_visitor():
    assert R.visitor(0, 0, 20, 0, 2, 20, 0)
    for bad in ((3, 0, 20, 0), (0, 1, 20, 0), (0, 0, 19, 0), (0, 0, 20, 1)):
        assert not R.visitor(*bad, 2, 20, 0)


def test_handoff():
    office = [(9, 17)] * 30
    assert R.span_share(19, office) == 0 and R.span_share(10, office) == 1 and R.span_share(19, office[:9]) is None
    assert R.handoff(1, 600, 0.0, 3, 30, 0.1)
    for bad in ((4, 600, 0.0), (1, 1801, 0.0), (1, 600, 0.1), (1, 600, None)):
        assert not R.handoff(*bad, 3, 30, 0.1)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
