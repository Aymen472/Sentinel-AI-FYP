"""Runs detector 3.4 on a running capture: learns first, then judges the last hour again every ten seconds."""
import threading
import time

import numpy as np

from pk3io import R, V, ip
from site_monitor34 import SiteMonitor34

WINDOW = 10
KEEP = 3600         # seconds of traffic that the checks can look back on
JOIN = 60           # the same alert after a longer pause is a new line on the screen

MEANING = {
    "slow_scan": "One device is trying many new targets", "scan": "One device is trying very many targets at once",
    "unknown_login": "An unknown device opens a remote login or file share", "new_login": "A known computer uses a remote login it never used before",
    "calls_back": "A computer connects back to an unknown device that had contacted it", "intruder_contact": "The unknown device is still in contact",
    "unknown_at_controller": "An unknown device talks to a controller", "unknown_at_machine": "An unknown device talks to a controller",
    "new_function": "A command that was never used before", "new_register": "A controller value that was never touched before",
    "card_replaced": "A known address moved to another network card",
    "mac_conflict": "Two network cards use one address: man in the middle", "flood": "Very many unknown senders at once",
    "broken_modbus": "Damaged or unanswered control messages", "slow_answers": "The controller answers more slowly than learned",
    "late_answer": "A controller answer came very late", "high_rate": "Far more control messages than learned", "new_status": "A status never seen before",
    "new_service_at_controller": "A known computer opens a new kind of connection to a controller",
    "new_device": "A new device is in the network", "new_service": "A known computer uses a new service", "ttl_changed": "Packets of a device take another path",
    "router_replaced": "The router was replaced", "router_port_changed": "The router uses another port",
    "value_step": "A measured value jumped", "value_range": "A measured value left its usual range",
}


class Stream(threading.Thread):
    """Collects fixed-size records from a pipe."""

    def __init__(self, pipe, dtype):
        super().__init__(daemon=True)
        self.pipe, self.dtype, self.parts, self.lock = pipe, dtype, [], threading.Lock()
        self.start()

    def run(self):
        rest = b""
        while part := self.pipe.read1(1 << 16):
            rest += part
            n = len(rest) // self.dtype.itemsize * self.dtype.itemsize
            if n:
                with self.lock:
                    self.parts.append(np.frombuffer(rest[:n], self.dtype))
                rest = rest[n:]

    def take(self):
        with self.lock:
            parts, self.parts = self.parts, []
        return np.concatenate(parts) if parts else np.zeros(0, self.dtype)


class LiveMonitor:
    def __init__(self, learn_seconds):
        self.learn_seconds = learn_seconds
        self.packets, self.values = np.zeros(0, R), np.zeros(0, V)
        self.model = None
        self.learned = None      # the packets and values of the learning period
        self.start = None        # time of the first packet; windows are counted from here
        self.done = 0.0          # everything before this time has been judged
        self.alerts = []
        self.late = 0            # packets that came after their time had been judged; must stay 0
        self.settled = set()     # review items that were already shown

    def add(self, packets, values):
        self.late += int((packets["ts"] < self.done).sum())
        self.packets = np.concatenate([self.packets, packets])
        self.values = np.concatenate([self.values, values])
        if self.start is None and len(self.packets):
            self.start = float(self.packets["ts"].min())

    def progress(self, now):
        if self.model is not None:
            return 1.0
        return 0.0 if self.start is None else min(1.0, (now - self.start) / self.learn_seconds)

    def load(self, packets, values):
        self.learned = packets, values
        self.model = SiteMonitor34().learn([packets], [values])

    def step(self, now):
        """-> True when the learning period has just ended"""
        if self.start is None:
            return False
        if self.model is None:
            end = self.start + self.learn_seconds
            if now < end + 2:
                return False
            p, v = self.packets, self.values
            self.load(p[p["ts"] < end], v[v["ts"] < end])
            self._forget(end)
            self.start = self.done = end
            return True
        limit = self.start + (now - 2 - self.start) // WINDOW * WINDOW  # whole windows only, two seconds for late records
        if limit <= self.done:
            return False
        begin = max(self.start, limit - KEEP)
        self._forget(begin)
        p, v = self.packets, self.values
        p, v = p[p["ts"] < limit], v[v["ts"] < limit]
        if len(p):
            # The detector counts its windows from the first packet. That packet is moved back to the start of our own
            # ten seconds, otherwise what happens just after a limit would fall into a window that has been judged already.
            p = p.copy()
            p["ts"][p["ts"].argmin()] = begin
            found = self.model.check(p, v)
            for w, check, subject, level in zip(found.w, found.check, found.subject, found.level):
                self._note(begin + w * WINDOW, check, int(subject), level)
        self.done = limit
        return False

    def _forget(self, before):
        self.packets = self.packets[self.packets["ts"] >= before]
        self.values = self.values[self.values["ts"] >= before]

    def _note(self, t, check, subject, level):
        if t + WINDOW / 2 < self.done:  # this window was judged before
            return
        if level == "review":
            if (check, subject) in self.settled:
                return
            self.settled.add((check, subject))
        for a in reversed(self.alerts):
            if (a["check"], a["address"]) == (check, ip(subject)) and level == "urgent" and t - a["last"] <= JOIN:
                a["last"] = max(a["last"], t)
                return
        self.alerts.append({
            "id": len(self.alerts) + 1, "check": check, "meaning": MEANING.get(check, check), "address": ip(subject),
            "level": level, "first": t, "last": t, "raised": time.time(), "approved": False})

    def approve(self, number):
        """The operator accepts a review item: the traffic of its device so far is learned as normal."""
        a = next((a for a in self.alerts if a["id"] == number and a["level"] == "review" and not a["approved"]), None)
        if a is None or self.model is None:
            return False
        q = self.packets[self.packets["ts"] < self.done]
        address = sum(int(x) << s for x, s in zip(a["address"].split("."), (24, 16, 8, 0)))
        if address:
            q = q[(q["src"] == address) | (q["dst"] == address)]
            self.load(np.concatenate([self.learned[0], q]), self.learned[1])
        a["approved"] = True
        return True
