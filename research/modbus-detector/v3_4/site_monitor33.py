"""Version 3.3 of the site monitor: adds urgent alerts for attacks on the ordinary computers of an industrial network.

Version 3.2 watched the control traffic and gave attacks on ordinary computers one review item. The new checks look at who opens
connections to whom. "Unknown" is a device that was absent in the learning period. "New" is a contact that was absent in it.
"""
from collections import OrderedDict

import numpy as np
import pandas as pd

from site_monitor import ARP, WINDOW, _service, h
from site_monitor32 import FLOOD, SiteMonitor31

LOGIN = [21, 22, 23, 3389, 5900, 5985, 5986]      # remote login and remote control
SHARE = [135, 139, 445]                           # Windows file sharing and remote services
INDUSTRIAL = [102, 502, 2404, 4712, 4840, 20000, 44818]  # S7, Modbus, IEC 104, synchrophasor, OPC UA, DNP3, EtherNet/IP
HOUR = 3600
SPREAD_KNOWN = 20    # new targets within an hour. Known computers reached 13 in normal development data
SPREAD_UNKNOWN = 6


class SiteMonitor33(SiteMonitor31):
    def learn(self, packets, values):
        super().learn(packets, values)
        p = np.concatenate(packets)
        speaks = np.isin(p["sp"], INDUSTRIAL) & (p["plen"] > 0) & ((p["dp"] >= 1024) | (p["dp"] == p["sp"]))
        self.machines = np.union1d(self.controllers, np.unique(p["src"][speaks & self.inside(p["src"])]))
        return self

    def check(self, p, v):
        found = super().check(p, v)
        w = ((p["ts"] - p["ts"].min()) // WINDOW).astype("i8")
        return pd.concat([found, self._computers(p, w)], ignore_index=True)

    def _contacts(self, p, w):
        """New contacts between two devices inside the site, without the false senders of a flood."""
        i = np.flatnonzero(_service(p) & (p["src"] != 0) & (p["proto"] != ARP) & self.inside(p["src"]) & self.inside(p["dst"]))
        dst = p["dst"][i]
        i = i[((dst >> 24) < 224) & ((dst & 255) != 255)]
        i = i[~np.isin(self.service_key(p[i]), self.new_services)]
        q = p[i]
        d = pd.DataFrame({
            "w": w[i], "ts": q["ts"], "src": q["src"].astype("i8"), "dst": q["dst"].astype("i8"), "dp": q["dp"].astype("i8"),
            "tcp": q["proto"] == 6, "unknown": ~np.isin(q["src"], self.ips), "to_unknown": ~np.isin(q["dst"], self.ips)})
        d = d.drop_duplicates(["w", "src", "dst", "dp", "tcp"])
        senders = d[d.unknown].groupby("w").src.nunique()
        return d[~(d.unknown & d.w.isin(senders.index[senders > FLOOD]))].sort_values("ts")

    def _computers(self, p, w):
        d = self._contacts(p, w)
        out, pairs = [], []

        def add(name, x, intruder=None):
            """intruder: the column with the unknown device, whose further contact with the same partner is followed"""
            if len(x):
                out.append(pd.DataFrame({"w": x.w, "check": name, "subject": x.src}).drop_duplicates())
                if intruder:
                    other = "dst" if intruder == "src" else "src"
                    pairs.append(pd.DataFrame({"a": x[intruder], "b": x[other], "ts": x.ts}))

        add("slow_scan", _spread(d[~d.unknown], SPREAD_KNOWN))
        add("slow_scan", _spread(d[d.unknown], SPREAD_UNKNOWN), "src")
        tcp = d[d.tcp]
        add("unknown_login", tcp[tcp.unknown & tcp.dp.isin(LOGIN + SHARE)], "src")
        add("new_login", tcp[~tcp.unknown & tcp.dp.isin(LOGIN)])
        add("unknown_at_machine", tcp[tcp.unknown & tcp.dst.isin(np.setdiff1d(self.machines, self.controllers).astype("i8"))], "src")
        add("calls_back", _calls_back(tcp), "dst")
        if pairs:
            out.append(self._goes_on(pd.concat(pairs), p, w))
        if not out:
            return pd.DataFrame({"w": [], "check": [], "subject": [], "level": []}).astype({"w": "i8", "subject": "i8"})
        return pd.concat(out).assign(level="urgent")

    def _goes_on(self, pairs, p, w):
        """Every later window in which the unknown device and its partner still exchange packets."""
        first = pairs.groupby(["a", "b"]).ts.min().reset_index()
        start = pd.concat([
            pd.Series(first.ts.values, h(first.a.values.astype("u4"), first.b.values.astype("u4"))),
            pd.Series(first.ts.values, h(first.b.values.astype("u4"), first.a.values.astype("u4")))]).groupby(level=0).min()
        i = np.flatnonzero(np.isin(p["src"], first.a.values.astype("u4")) | np.isin(p["dst"], first.a.values.astype("u4")))
        begun = start.reindex(h(p["src"][i], p["dst"][i])).values
        i = i[begun <= p["ts"][i]]
        a = np.where(np.isin(p["src"][i], first.a.values.astype("u4")), p["src"][i], p["dst"][i]).astype("i8")
        return pd.DataFrame({"w": w[i], "check": "intruder_contact", "subject": a}).drop_duplicates()


def _spread(d, limit):
    """The contacts at which a sender has reached `limit` new targets (address and port) within the last hour."""
    keep = []
    for _, g in d.groupby("src"):
        recent = OrderedDict()
        for i, dst, dp, ts in zip(g.index, g.dst, g.dp, g.ts):
            recent.pop((dst, dp), None)
            recent[dst, dp] = ts
            while next(iter(recent.values())) < ts - HOUR:
                recent.popitem(last=False)
            if len(recent) >= limit:
                keep.append(i)
    return d.loc[keep]


def _calls_back(tcp):
    """A device opens a connection to an unknown device that had contacted it before, as a reverse shell does."""
    before = tcp[tcp.unknown].groupby(["src", "dst"]).ts.min()
    x = tcp[tcp.to_unknown]
    if not len(x) or not len(before):
        return x.iloc[:0]
    first = before.reindex(pd.MultiIndex.from_arrays([x.dst, x.src])).values
    return x[first < x.ts.values]
