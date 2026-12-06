"""Single-flight background snapshot refresher for the Phase 6 dashboard.

- At most one refresh (live ES collection + report generation) runs at a time, in a worker thread.
- Requests that arrive while a refresh is running are coalesced: one follow-up refresh covers all
  of them, so a refresh requested at time T always reflects state written before T (e.g. a triage
  change) - never an older in-flight run.
- Readers (/health, cached /api/snapshot) never wait for a refresh: they read the last snapshot
  under a lock that is held only for a pointer swap.
- Callers that need fresh data can wait with a timeout and are told whether they got it.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple


class SnapshotRefresher:
    def __init__(self, build: Callable[[], Dict[str, Any]]):
        self._build = build
        self._cond = threading.Condition()
        self._requested = 0
        self._completed = 0
        self._running = False
        self.snapshot: Optional[Dict[str, Any]] = None
        self.last_error: Optional[str] = None
        self.last_refresh_mono = 0.0
        self.last_duration_s: Optional[float] = None
        self.refresh_count = 0

    @property
    def refreshing(self) -> bool:
        with self._cond:
            return self._running

    def current(self) -> Optional[Dict[str, Any]]:
        with self._cond:
            return self.snapshot

    def request(self, wait: bool = False, timeout: Optional[float] = None) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Ask for a refresh. Returns (snapshot, fresh): fresh=True only if a refresh that started
        after this call finished within `timeout`; otherwise the last cached snapshot is returned."""
        with self._cond:
            self._requested += 1
            target = self._requested
            if not self._running:
                self._running = True
                threading.Thread(target=self._worker, name="snapshot-refresh", daemon=True).start()
            if not wait:
                return self.snapshot, False
            done = self._cond.wait_for(lambda: self._completed >= target, timeout)
            return self.snapshot, bool(done and self.last_error is None)

    def _worker(self) -> None:
        while True:
            with self._cond:
                if self._completed >= self._requested:
                    self._running = False
                    self._cond.notify_all()
                    return
                target = self._requested
            t0 = time.monotonic()
            try:
                snap = self._build()
                with self._cond:
                    self.snapshot = snap
                    self.last_error = None
            except Exception as exc:  # keep serving the previous snapshot
                with self._cond:
                    self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            with self._cond:
                self.last_duration_s = round(time.monotonic() - t0, 3)
                self.last_refresh_mono = time.monotonic()
                self.refresh_count += 1
                self._completed = target
                self._cond.notify_all()
