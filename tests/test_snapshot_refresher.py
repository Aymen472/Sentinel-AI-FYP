"""L2: single-flight background snapshot refresh; /health must not block on a slow refresh."""
import json
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from _paths import ROOT, load

sr = load("sentinel_p6_snapshot_refresher", ROOT / "phase-6" / "src" / "snapshot_refresher.py")


class SlowBuild:
    def __init__(self, delay=0.3, fail_on=()):
        self.delay, self.fail_on = delay, set(fail_on)
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.lock = threading.Lock()

    def __call__(self):
        with self.lock:
            self.calls += 1
            n = self.calls
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            time.sleep(self.delay)
            if n in self.fail_on:
                raise RuntimeError("es down")
            return {"n": n}
        finally:
            with self.lock:
                self.active -= 1


class TestSnapshotRefresher(unittest.TestCase):
    def test_wait_returns_fresh_snapshot(self):
        b = SlowBuild(0.05)
        r = sr.SnapshotRefresher(b)
        snap, fresh = r.request(wait=True, timeout=5)
        self.assertEqual((snap, fresh), ({"n": 1}, True))
        self.assertFalse(r.refreshing)

    def test_single_flight_and_coalescing(self):
        b = SlowBuild(0.3)
        r = sr.SnapshotRefresher(b)
        r.request(wait=False)  # run 1 starts
        time.sleep(0.05)
        results = []
        ts = [threading.Thread(target=lambda: results.append(r.request(wait=True, timeout=5))) for _ in range(10)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(b.max_active, 1, "refreshes must never overlap")
        self.assertEqual(b.calls, 2, "10 requests during run 1 coalesce into exactly one follow-up run")
        self.assertTrue(all(fresh and snap == {"n": 2} for snap, fresh in results))

    def test_request_during_run_gets_a_run_that_started_after_it(self):
        b = SlowBuild(0.2)
        r = sr.SnapshotRefresher(b)
        r.request(wait=False)
        time.sleep(0.05)
        snap, fresh = r.request(wait=True, timeout=5)
        self.assertTrue(fresh)
        self.assertEqual(snap, {"n": 2})  # not the in-flight run 1, which started before the request

    def test_timeout_returns_cached_not_fresh(self):
        b = SlowBuild(0.05)
        r = sr.SnapshotRefresher(b)
        r.request(wait=True, timeout=5)
        b.delay = 3.0
        t0 = time.monotonic()
        snap, fresh = r.request(wait=True, timeout=0.1)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual((snap, fresh), ({"n": 1}, False))
        self.assertTrue(r.refreshing)
        r.request(wait=True, timeout=10)

    def test_failed_refresh_keeps_previous_snapshot(self):
        b = SlowBuild(0.01, fail_on={2})
        r = sr.SnapshotRefresher(b)
        r.request(wait=True, timeout=5)
        snap, fresh = r.request(wait=True, timeout=5)
        self.assertEqual(snap, {"n": 1})
        self.assertFalse(fresh)
        self.assertIn("es down", r.last_error)
        snap, fresh = r.request(wait=True, timeout=5)
        self.assertEqual((snap, fresh), ({"n": 3}, True))
        self.assertIsNone(r.last_error)


class TestHealthDuringRefresh(unittest.TestCase):
    def test_health_fast_while_refresh_runs(self):
        app = load("sentinel_p6_app", ROOT / "phase-6" / "src" / "app.py", add_dir_to_path=True)
        base = {"platform_health": {"es_reachable": True, "kibana_reachable": True},
                "metadata": {"generated_utc": "t"}, "executive_summary": {"unified_posture": {}}}
        old_build = app._REFRESHER._build
        app._REFRESHER._build = lambda: (time.sleep(4.0), dict(base))[1]
        app._REFRESHER.snapshot = dict(base)
        server = ThreadingHTTPServer(("127.0.0.1", 0), app.DashboardHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            app._REFRESHER.request(wait=False)
            time.sleep(0.1)
            t0 = time.monotonic()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                body = json.loads(resp.read())
                code = resp.status
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 200)
            self.assertEqual(body["status"], "ready")
            self.assertTrue(body["refreshing"])
            self.assertLess(elapsed, 2.5, "/health must not wait for the 4 s refresh")
        finally:
            app._REFRESHER.request(wait=True, timeout=15)
            app._REFRESHER._build = old_build
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
