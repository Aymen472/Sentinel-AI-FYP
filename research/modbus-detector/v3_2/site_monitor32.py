"""Version 3.2 of the site monitor: the same measurements as version 3 with fewer repeated and avoidable alerts.

Two levels. "urgent" is raised in every window in which it holds: the control traffic itself is touched.
"review" is raised once per new item, for example a new computer or a new service, and then waits for the operator's approval.
"""
import numpy as np
import pandas as pd

from site_monitor import ARP, WINDOW, SiteMonitor, _service, h

DYNAMIC = 49152   # ports from here on are handed out at random by the operating system and count as one service
SCAN = 20         # one sender with more new targets than this in one window is scanning
FLOOD = 20        # more unknown senders than this in one window is a flood with false addresses
URGENT_V3 = {"mac_conflict", "broken_modbus", "new_function", "new_register", "slow_answers", "late_answer", "new_status", "high_rate"}
VALUES = {"value_step", "value_range"}  # measured values jump for good reasons, so these are review items, once per device


def private(ip):
    ip = ip.astype("u8")
    return ((ip >> np.uint64(24)) == 10) | ((ip >> np.uint64(20)) == (172 << 4 | 1)) | ((ip >> np.uint64(16)) == (192 << 8 | 168)) | ((ip >> np.uint64(16)) == (169 << 8 | 254)) | (ip >= np.uint64(224 << 24))


class SiteMonitor31(SiteMonitor):
    def _learn_ml(self, w):
        self.forest = None  # version 3 showed that the ML score found nothing more

    def inside(self, ip):
        return private(ip) | np.isin(ip, self.site)

    def service_key(self, p):
        """Internet servers change their addresses all the time, so for them only the port counts."""
        dst = np.where(self.inside(p["dst"]), p["dst"], 0)
        return h(p["src"], dst, np.minimum(p["dp"], DYNAMIC))

    def learn(self, packets, values):
        super().learn(packets, values)
        p = np.concatenate(packets)
        answers = (p["sp"] == 502) & (p["nfr"] > 0)
        self.controllers = np.unique(p["src"][answers])
        asks = (p["dp"] == 502) & (p["nfr"] > 0)
        self.site = np.unique(np.concatenate([self.controllers, p["src"][asks], p["src"][p["proto"] == ARP]]))
        self.new_services = np.unique(self.service_key(p[_service(p)]))
        ok = (p["src"] != 0) & (p["smac"] != 0)
        pairs = np.unique(np.stack([p["smac"][ok], p["src"][ok].astype("u8")], 1), axis=0)
        mac, n = np.unique(pairs[:, 0], return_counts=True)
        self.routers = mac[n >= 2]
        self.routed = np.unique(pairs[np.isin(pairs[:, 0], self.routers), 1])  # addresses seen behind a router
        return self

    def check(self, p, v):
        base = super().check(p, v)
        values = base[base.check.isin(VALUES)].sort_values("w").drop_duplicates(["check", "subject"])
        base = base[base.check.isin(URGENT_V3)].copy()
        t0 = p["ts"].min()
        w = ((p["ts"] - t0) // WINDOW).astype("i8")
        kept = self._router_replaced(base, p, w)
        parts = [kept.assign(level="urgent")]
        parts.append(values.assign(level="review"))
        moved = base.drop(kept.index)
        if len(moved):
            parts.append(pd.DataFrame({"w": [moved.w.min()], "check": "router_replaced", "subject": 0, "level": "review"}))

        def add(name, level, win, subject):
            if len(win):
                d = pd.DataFrame({"w": win, "check": name, "subject": np.asarray(subject).astype("i8")}).drop_duplicates()
                parts.append(d.assign(level=level))

        def once(name, mask, key):
            """review: only the first time that this item appears"""
            i = np.flatnonzero(mask)
            if len(i):
                _, first = np.unique(key[i], return_index=True)
                add(name, "review", w[i[first]], p["src"][i[first]])

        ok = p["src"] != 0
        new = ok & ~np.isin(p["src"], self.ips)
        new &= ~self._web_answer(p, new)
        serv = _service(p) & ok
        to_plc = np.isin(p["dst"], self.controllers)
        novel = np.zeros(len(p), bool)
        novel[serv] = ~np.isin(self.service_key(p[serv]), self.new_services)
        m = new & to_plc & (p["proto"] != ARP) & ~self._asked_by_controller(p, new)
        add("unknown_at_controller", "urgent", w[m], p["src"][m])
        m = novel & ~new & to_plc
        add("new_service_at_controller", "urgent", w[m], p["src"][m])
        if new.any():
            d = pd.DataFrame({"w": w[new], "s": p["src"][new]}).drop_duplicates().groupby("w").size()
            many = d.index[d > FLOOD].values
            add("flood", "urgent", many, np.zeros(len(many)))
            calm = new & ~np.isin(w, many)
            once("new_device", calm, p["src"])
            m = np.isin(w, many) & new & to_plc
            if m.any():  # one line for the flood instead of one per false address
                parts[1:] = [x[~((x.check == "unknown_at_controller") & x.w.isin(many))] for x in parts[1:]]
        if novel.any():
            q = p[novel]
            d = pd.DataFrame({"w": w[novel], "s": q["src"].astype("i8"), "k": h(q["dst"], q["dp"])}).drop_duplicates()
            n = d.groupby(["w", "s"]).size()
            n = n[n > SCAN].reset_index()
            add("scan", "urgent", n.w.values, n.s.values)
            key = np.zeros(len(p), "u8")
            key[novel] = self.service_key(q)
            once("new_service", novel & ~new & ~to_plc, key)
        known = ok & np.isin(p["src"], self.ips) & (p["proto"] != ARP)
        k = h(p["src"], p["ttl"])
        once("ttl_changed", known & ~np.isin(k, self.ttls), k)
        return pd.concat(parts, ignore_index=True)

    def _web_answer(self, p, new):
        """A server on the internet that the site contacted first. The contact itself is judged as a service of the sender."""
        out = np.zeros(len(p), bool)
        i = np.flatnonzero(new & ~self.inside(p["src"]))
        if len(i):
            j = np.flatnonzero(~self.inside(p["dst"]))
            a = pd.Series(p["ts"][i]).groupby(p["src"][i]).min()
            b = pd.Series(p["ts"][j]).groupby(p["dst"][j]).min().reindex(a.index)
            out[i] = np.isin(p["src"][i], a.index[(b <= a).values].values)
        return out

    def _asked_by_controller(self, p, new):
        """An unknown server that a controller contacted first, such as a new time server. It stays a review item."""
        a = new & np.isin(p["dst"], self.controllers)
        b = np.isin(p["src"], self.controllers) & np.isin(p["dst"], np.unique(p["src"][a]))
        first_in = pd.Series(p["ts"][a]).groupby(h(p["dst"][a], p["src"][a])).min()
        first_out = pd.Series(p["ts"][b]).groupby(h(p["src"][b], p["dst"][b])).min().reindex(first_in.index)
        out = np.zeros(len(p), bool)
        out[a] = np.isin(h(p["dst"][a], p["src"][a]), first_in.index[(first_out <= first_in).values].values) & (p["sp"][a] <= p["dp"][a]) & (p["dp"][a] != 502)
        return out

    def _router_replaced(self, base, p, w):
        """Addresses behind a router all move to a new card when the router is replaced. Without the old card still being
        active this is a replacement, not a man in the middle."""
        c = base[base.check == "mac_conflict"]
        moved = c.subject.isin(self.routed.astype("i8"))
        if not moved.any():
            return base
        old = np.isin(p["smac"], self.routers)
        last = np.unique(w[old])
        idx = np.searchsorted(last, c.w.values, side="right") - 1
        gone = np.ones(len(c), bool) if not len(last) else (idx < 0) | (c.w.values - last[np.maximum(idx, 0)] > 30)
        return base.drop(c.index[moved.values & gone])
