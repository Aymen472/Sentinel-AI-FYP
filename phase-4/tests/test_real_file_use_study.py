"""The fast engine of research/real_file_use_v1 must give the same alerts as the deployed slow-theft rules."""
import random
import sys
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "research" / "real_file_use_v1")]
import engine as en  # noqa: E402
import extract as ex  # noqa: E402
import slow_theft as st  # noqa: E402

EPOCH = date(1970, 1, 1)


class SameAsLive(unittest.TestCase):
    def test_random_users(self):
        fired = 0
        for seed in range(60):
            r = random.Random(seed)
            live, fast, parent = {}, {}, {}
            for d in sorted(r.sample(range(20000, 20070), r.randint(5, 45))):
                day = EPOCH + timedelta(days=d)
                for hour in r.sample(range(24), r.randint(1, 6)):
                    names = set()
                    for _ in range(r.choice([1, 5, 12, 18, 30])):
                        depth = r.randint(1, 3)
                        names.add("/" + "/".join(f"n{r.randint(0, 25)}" for _ in range(depth)))
                    live.setdefault(day, {}).setdefault("read", {})[datetime(day.year, day.month, day.day, hour)] = {n.replace("/", "\\") for n in names}
                    fast.setdefault(d, {})[d * 24 + hour] = {ex.h64(n) for n in names}
                    parent.update({ex.h64(n): ex.h64(n.rsplit("/", 1)[0]) for n in names})
            rows = {}
            en.judge_live(fast, parent, rows, sorted(fast))
            want = [(x["day"], x["week"], x["hour_rule"], x["fired"]) for x in st.judge_files(live)]
            self.assertEqual(list(rows.values()), want)
            fired += sum(bool(x[3]) for x in want)
        self.assertGreater(fired, 20)

    def test_new_counts(self):
        f, p = {10: {240: {1, 2}}, 12: {288: {2, 3}, 289: {4}}, 50: {1200: {1}}}, {1: 0, 2: 0, 3: 0, 4: 0}
        c = en.Counts(f, p)
        self.assertEqual([c.row(d) for d in (10, 12, 50)], [(2, 2, 2, 2, 2, 2), (2, 3, 4, 1, 2, 4), (1, 1, 1, 1, 1, 1)])

    def test_added_files_equal_real_new_files(self):
        r = random.Random(3)
        for _ in range(30):
            by_day = {d: {d * 24 + h: {r.randint(1, 40) for _ in range(r.randint(1, 15))} for h in r.sample(range(24), 3)}
                      for d in r.sample(range(100, 130), 12)}
            parent, added, full, k = {x: 0 for x in range(1, 41)}, {}, {d: dict(h) for d, h in by_day.items()}, -2
            for d in range(110, 114):
                added[d] = {d * 24 + h: r.randint(1, 9) for h in (9, 10)}
                for h, n in added[d].items():
                    full.setdefault(d, {})[h] = full.get(d, {}).get(h, set()) | set(range(k - n, k))
                    parent.update(dict.fromkeys(range(k - n, k), -1))
                    k -= n
            a, b = en.Counts(by_day, parent), en.Counts(full, parent)
            for d in sorted(full):
                self.assertEqual(a.row(d, added), b.row(d))


if __name__ == "__main__":
    unittest.main()
