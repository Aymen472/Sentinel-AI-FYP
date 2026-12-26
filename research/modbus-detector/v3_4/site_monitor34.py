"""Version 3.4 of the site monitor: reads Siemens S7 and accepts the site's own router on another of its ports.

The packet records come from pk3s7.c. For S7 on port 102 it fills unit (0x32), exc (message type), txid (function) and, for reads and
writes, addr and qty (data block and byte offset of the first item). S7comm-plus (0x72) can be protected, so only its presence is known.
"""
import numpy as np
import pandas as pd

from site_monitor import WINDOW, h
from site_monitor33 import SiteMonitor33

S7 = 0x32
REQUEST = [1, 7]        # job and user data
WRITE = 5
PORTS_OF_ROUTER = 128   # a router or switch numbers the cards of its ports from one base address
ROUTED = 5              # addresses behind one card before it counts as a router
RATE = 3                # times the busiest learned window


class SiteMonitor34(SiteMonitor33):
    def learn(self, packets, values):
        super().learn(packets, values)
        p = np.concatenate(packets)
        ok = (p["src"] != 0) & (p["smac"] != 0)
        pairs = np.unique(np.stack([p["smac"][ok], p["src"][ok].astype("u8")], 1), axis=0)
        card, n = np.unique(pairs[:, 0], return_counts=True)
        self.router_cards = card[n >= ROUTED]
        s = p[self._s7(p)]
        self.s7_functions = np.unique(self._function(s))
        self.s7_writes = np.unique(self._target(s[s["txid"] == WRITE]))
        self.s7_servers = np.unique(s["dst"])
        self.s7_rate = 0
        for part in packets:
            q = part[self._s7(part)]
            if len(q):
                self.s7_rate = max(self.s7_rate, self._rate(q, part["ts"].min()).max())
        return self

    def check(self, p, v):
        found = super().check(p, v)
        w = ((p["ts"] - p["ts"].min()) // WINDOW).astype("i8")
        return pd.concat([self._own_router(found, p, w), self._s7_alerts(p, w)], ignore_index=True)

    # router

    def _is_router(self, cards):
        """A learned router card, or its neighbour: another port of the same device."""
        cards = cards.astype("i8")
        out = np.zeros(len(cards), bool)
        for r in self.router_cards.astype("i8"):
            out |= np.abs(cards - r) < PORTS_OF_ROUTER
        return out

    def _own_router(self, found, p, w):
        """Network-card conflicts whose only new cards belong to the site's router become one review item."""
        c = found[found.check == "mac_conflict"]
        if not len(c) or not len(self.router_cards):
            return found
        own = []
        for ip in c.subject.unique():
            q = p[p["src"] == ip]
            cards = np.unique(q["smac"][q["smac"] != 0])
            new = cards[~np.isin(h(np.full(len(cards), ip, "u4"), cards), self.macs)]
            if self._is_router(new).all():
                own.append(ip)
        x = c[c.subject.isin(own)]
        if not len(x):
            return found
        item = pd.DataFrame({"w": [x.w.min()], "check": "router_port_changed", "subject": 0, "level": "review"})
        return pd.concat([found.drop(x.index), item], ignore_index=True)

    # S7

    def _s7(self, p):
        return (p["unit"] == S7) & (p["nfr"] == 0) & (p["dp"] == 102) & np.isin(p["exc"], REQUEST) & (p["proto"] == 6)

    def _function(self, s):
        return h(s["src"], s["dst"], s["exc"].astype("u8") << np.uint64(16) | s["txid"])

    def _target(self, s):
        return h(s["src"], s["dst"], s["addr"].astype("u8") << np.uint64(16) | s["qty"])

    def _rate(self, s, t0):
        return pd.Series(1, h(((s["ts"] - t0) // WINDOW).astype("u8"), s["dst"])).groupby(level=0).size()

    def _s7_alerts(self, p, w):
        i = np.flatnonzero(self._s7(p))
        i = i[np.isin(p["dst"][i], self.s7_servers)]
        s = p[i]
        out = []

        def add(name, m):
            if m.any():
                out.append(pd.DataFrame({"w": w[i][m], "check": name, "subject": s["src"][m].astype("i8")}).drop_duplicates())

        if len(i):
            add("s7_new_function", ~np.isin(self._function(s), self.s7_functions))
            add("s7_new_write", (s["txid"] == WRITE) & ~np.isin(self._target(s), self.s7_writes))
            rate = self._rate(s, p["ts"].min())
            busy = rate.index[rate > RATE * self.s7_rate]
            add("s7_high_rate", np.isin(h(w[i].astype("u8"), s["dst"]), busy))
        if not out:
            return pd.DataFrame({"w": [], "check": [], "subject": [], "level": []}).astype({"w": "i8", "subject": "i8"})
        return pd.concat(out).assign(level="urgent")
