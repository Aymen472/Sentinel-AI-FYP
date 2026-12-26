"""Learns one Modbus/TCP site from an attack-free recording and then checks new packets in 10-second windows.

Input: packet and register-change records written by packet_reader (pk3.c). Nothing is carried over from one site to another:
every limit comes from the learning period of the site itself.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

WINDOW = 10.0          # seconds
MIN_VALUE_TIME = 3600  # value jumps and status bits are judged only after at least one hour of learning
MIN_RANGE_TIME = 86400  # value ranges need a full day, because levels and temperatures drift
MANY_NEW = 20          # more unknown senders than this in one window become one "many unknown senders" alert
INCIDENT_GAP = 1800.0  # the same alert on the same subject within 30 minutes is one incident
ARP = 254
MAC_MEMORY = 30        # windows: two network cards for one address within 5 minutes is a conflict
CHECKS = ["new_device", "mac_conflict", "card_replaced", "new_service", "new_function", "new_register", "broken_modbus", "ttl_changed", "slow_answers", "late_answer", "high_rate", "value_range", "value_step", "new_status", "ml_site"]
ALERTS = [c for c in CHECKS if c != "ml_site"]  # the ML score is shown for information and raises no alert
ML = ["requests", "answers", "lat_med", "lat_max", "orphans", "exceptions", "registers", "size"]


def h(*cols):
    out = np.zeros(len(cols[0]), "u8")
    for c in cols:
        out = (out ^ np.asarray(c).astype("u8")) * np.uint64(0x9E3779B97F4A7C15)
        out ^= out >> np.uint64(29)
    return out


def _pairs(p, t0):
    """One row per client, server and window, from the Modbus requests and answers."""
    m = p["nfr"] > 0
    q = p[m & ((p["dp"] == 502) | (p["sp"] == 502))]
    req = q["dp"] == 502
    d = pd.DataFrame({
        "w": ((q["ts"] - t0) // WINDOW).astype("i8"), "cl": np.where(req, q["src"], q["dst"]), "sv": np.where(req, q["dst"], q["src"]),
        "req": req, "lat": np.where(q["lat"] >= 0, q["lat"], np.nan), "orphan": q["lat"] == -2, "exc": q["exc"] > 0,
        "reg": np.where(req, q["addr"].astype("i8") << 8 | q["fc"], -1), "size": q["plen"].astype("f4"), "ts": q["ts"],
    })
    if not len(d):
        return pd.DataFrame(columns=["w", "cl", "sv", "requests", "answers", "lat_med", "lat_max", "orphans", "exceptions", "registers", "size"])
    g = d.groupby(["w", "cl", "sv"], sort=True)
    o = g.agg(n=("req", "size"), requests=("req", "sum"), lat_med=("lat", "median"), lat_max=("lat", "max"), orphans=("orphan", "sum"), exceptions=("exc", "sum"), registers=("reg", "nunique"), size=("size", "mean"))
    o["answers"] = o.n - o.requests
    return o.drop(columns="n").reset_index()


class SiteMonitor:
    def learn(self, packets, values):
        """packets and values: lists of arrays, one per attack-free recording"""
        p = np.concatenate(packets)
        ok = p["src"] != 0
        self.ips = np.unique(p["src"][ok])
        self.macs = np.unique(h(p["src"][ok], p["smac"][ok]))
        x = p[ok & (p["proto"] != ARP)]
        self.ttls = np.unique(h(x["src"], x["ttl"]))
        s = _service(p)
        self.services = np.unique(h(p["src"][s], p["dst"][s], p["dp"][s]))
        r = (p["nfr"] > 0) & (p["dp"] == 502)
        self.functions = np.unique(h(p["src"][r], p["dst"][r], p["fc"][r]))
        self.registers = np.unique(h(p["dst"][r], p["fc"][r], p["addr"][r]))
        self.max_pdus = max(1, int(p["nfr"].max()))
        self.bad_ok = bool((p["badlen"] > 0).any())
        w = pd.concat([_pairs(a, a["ts"].min()) for a in packets])
        g = w.groupby(["cl", "sv"])
        self.pair = g.agg(req_max=("requests", "max"), lat_top=("lat_med", "max"), late_top=("lat_max", "max"), orphans=("orphans", "max"), exceptions=("exceptions", "max"), windows=("w", "size"))
        self._learn_values(np.concatenate(values))
        learned = sum(a["ts"].max() - a["ts"].min() for a in packets)
        self.use_range = learned >= MIN_RANGE_TIME
        if learned < MIN_VALUE_TIME:
            self.values["n"] = 0
            self.status_keys = self.status_keys[:0]
        self._learn_ml(w)
        self.known_macs = np.unique(p["smac"][ok])
        return self

    def _learn_values(self, v):
        k = h(v["sv"], v["unit"], v["fc"], v["addr"])
        d = pd.DataFrame({"k": k, "val": v["val"].astype("i4"), "ts": v["ts"], "step": np.where(v["first"] > 0, 0, np.abs(v["val"].astype("i4") - v["prev"].astype("i4")))})
        bits = np.isin(v["fc"], [1, 2])
        self.status = np.unique(h(k[bits], v["val"][bits]))
        self.status_keys = np.unique(k[bits])
        d = d[~bits]
        self.values = d.groupby("k").agg(lo=("val", "min"), hi=("val", "max"), step=("step", "max"), n=("val", "size"))
        # Test each limit on the learning period itself: limits from the first 70% must hold for the rest.
        # A register that fails (for example a slow trend) gets no value check.
        if len(d):
            cut = d.ts.min() + 0.7 * (d.ts.max() - d.ts.min())
            early = d[d.ts <= cut].groupby("k").agg(lo=("val", "min"), hi=("val", "max"), step=("step", "max"))
            late = d[d.ts > cut].join(early, on="k", rsuffix="_e")
            span = late.hi - late.lo
            broke = (late.val > late.hi + 0.1 * span + 1) | (late.val < late.lo - 0.1 * span - 1) | (late.step > 1.5 * late.step_e + 1) | late.lo.isna()
            self.values["n"] = self.values.n.where(~self.values.index.isin(late.k[broke].unique()) & self.values.index.isin(late.k.unique()), 0)

    def _ml_input(self, q):
        x = np.log1p(q[ML].fillna(0).astype("f8") * [1, 1, 1000, 1000, 1, 1, 1, 1])
        c = pd.MultiIndex.from_frame(q[["cl", "sv"]])
        return (x.values - self.ml_mid.reindex(c).values) / self.ml_spread.reindex(c).values

    def _learn_ml(self, w):
        """Isolation forest on this site's own request and answer pattern. No attack examples and no other site are used."""
        self.forest = None
        n = w.groupby(["cl", "sv"]).w.transform("size")
        w = w[n >= 30]
        if len(w) < 200:
            return
        x = np.log1p(w[ML].fillna(0).astype("f8") * [1, 1, 1000, 1000, 1, 1, 1, 1]).set_axis(pd.MultiIndex.from_frame(w[["cl", "sv"]]))
        g = x.groupby(level=[0, 1])
        self.ml_mid = g.median()
        self.ml_spread = (g.quantile(0.95) - g.quantile(0.05)).clip(lower=0.1)
        z = self._ml_input(w)
        first = np.arange(len(w)) < 0.7 * len(w)
        self.forest = IsolationForest(n_estimators=200, max_samples=min(4096, int(first.sum())), random_state=7).fit(z[first])
        self.ml_limit = float(np.quantile(-self.forest.score_samples(z[~first]), 0.999))

    def check(self, p, v):
        """-> table with one row per window, check and subject"""
        t0 = p["ts"].min()
        w = ((p["ts"] - t0) // WINDOW).astype("i8")
        out = []

        def add(name, win, subject):
            if len(win):
                out.append(pd.DataFrame({"w": win, "check": name, "subject": np.asarray(subject).astype("i8")}).drop_duplicates())

        ok = p["src"] != 0
        new = ok & ~np.isin(p["src"], self.ips)
        if new.any():
            d = pd.DataFrame({"w": w[new], "s": p["src"][new].astype("i8")}).drop_duplicates()
            many = d.groupby("w").s.transform("size") > MANY_NEW
            add("new_device", d.w[~many].values, d.s[~many].values)
            add("new_device", d.w[many].values, np.zeros(many.sum()))
        known = ok & ~new
        self._cards(p, w, ok, known, add)
        m = known & (p["proto"] != ARP) & ~np.isin(h(p["src"], p["ttl"]), self.ttls)
        add("ttl_changed", w[m], p["src"][m])
        m = known & _service(p) & ~np.isin(h(p["src"], p["dst"], p["dp"]), self.services)
        add("new_service", w[m], p["src"][m])
        r = known & (p["nfr"] > 0) & (p["dp"] == 502)
        m = r & ~np.isin(h(p["src"], p["dst"], p["fc"]), self.functions)
        add("new_function", w[m], p["src"][m])
        m = r & ~np.isin(h(p["dst"], p["fc"], p["addr"]), self.registers)
        add("new_register", w[m], p["src"][m])
        m = known & ((p["nfr"] > self.max_pdus) | ((p["badlen"] > 0) & (not self.bad_ok)))
        add("broken_modbus", w[m], p["src"][m])
        q = _pairs(p, t0).merge(self.pair, left_on=["cl", "sv"], right_index=True, suffixes=("", "_l"))
        if len(q):
            m = (q.orphans > q.orphans_l * 1.5 + 1) | (q.exceptions > q.exceptions_l * 1.5 + 2)
            add("broken_modbus", q.w[m].values, q.sv[m].values)
            m = q.requests > q.req_max * 1.5 + 3
            add("high_rate", q.w[m].values, q.cl[m].values)
            m = q.lat_max > np.maximum(3 * q.late_top, q.late_top + 1)
            add("late_answer", q.w[m].values, q.sv[m].values)
            if self.forest is not None:
                z = q[pd.MultiIndex.from_frame(q[["cl", "sv"]]).isin(self.ml_mid.index)]
                if len(z):
                    odd = -self.forest.score_samples(self._ml_input(z)) > self.ml_limit
                    add("ml_site", z.w[odd].values, z.sv[odd].values)
            slow = (q.lat_med > q.lat_top * 1.5 + 0.001) & (q.windows >= 6)
            q = q.assign(slow=slow).sort_values(["cl", "sv", "w"])
            before = q.groupby(["cl", "sv"]).slow.shift(1, fill_value=False) & (q.groupby(["cl", "sv"]).w.diff() == 1)
            m = q.slow & before
            add("slow_answers", q.w[m].values, q.sv[m].values)
        if len(v):
            k = pd.DataFrame({"k": h(v["sv"], v["unit"], v["fc"], v["addr"])}).merge(self.values, left_on="k", right_index=True, how="left")
            vw = ((v["ts"] - t0) // WINDOW).astype("i8")
            val, prev = v["val"].astype("f8"), v["prev"].astype("f8")
            span = (k.hi - k.lo).values
            learned = (k.n >= 20).values   # a register that hardly moved while learning gives no usable range
            m = learned & ((val > k.hi.values + 0.1 * span + 1) | (val < k.lo.values - 0.1 * span - 1))
            if self.use_range:
                add("value_range", vw[m], v["sv"][m])
            m = learned & (v["first"] == 0) & (np.abs(val - prev) > 1.5 * k.step.values + 1)
            add("value_step", vw[m], v["sv"][m])
            kk = k.k.values
            m = np.isin(kk, self.status_keys) & ~np.isin(h(kk, v["val"]), self.status)
            add("new_status", vw[m], v["sv"][m])
        if not out:
            return pd.DataFrame({"w": np.array([], "i8"), "check": np.array([], object), "subject": np.array([], "i8")})
        return pd.concat(out, ignore_index=True)

    def _cards(self, p, w, ok, known, add):
        """A known address sends from an unknown network card. Two cards for one address, or one card for two addresses, points
        to man-in-the-middle; a card that simply takes over is reported once as a replacement."""
        odd = known & (p["smac"] != 0) & ~np.isin(h(p["src"], p["smac"]), self.macs)  # card 0 is the recording host itself
        if not odd.any():
            return
        seen = pd.DataFrame({"w": w[ok], "ip": p["src"][ok].astype("i8"), "mac": p["smac"][ok]}).drop_duplicates()
        seen = seen[seen.mac != 0]
        d = pd.DataFrame({"w": w[odd], "ip": p["src"][odd].astype("i8"), "mac": p["smac"][odd]}).drop_duplicates()
        first = seen.groupby(["mac", "ip"]).w.min().reset_index()
        used = {m: sorted(zip(x.w, x.ip)) for m, x in first[first.mac.isin(d.mac)].groupby("mac")}
        d["shared"] = [any(a <= r.w and i != r.ip for a, i in used[r.mac]) for r in d.itertuples()]
        d.loc[d.mac.isin(self.known_macs), "shared"] = True
        other = seen[seen.ip.isin(d.ip)].sort_values("w")
        d["twin"] = False
        for i, x in d.groupby("ip"):
            o = other[other.ip == i]
            for m, y in x.groupby("mac"):
                t = o.w[o.mac != m].values
                if len(t):
                    j = np.searchsorted(t, y.w.values, side="right") - 1
                    d.loc[y.index, "twin"] = (j >= 0) & (y.w.values - t[np.maximum(j, 0)] <= MAC_MEMORY)
        d = d.sort_values("w")
        d["conflict"] = (d.shared | d.twin).groupby([d.ip, d.mac]).cummax()
        c = d[d.conflict]
        add("mac_conflict", c.w.values, c.ip.values)
        r = d[~d.conflict].drop_duplicates(["ip", "mac"])
        add("card_replaced", r.w.values, r.ip.values)


def _service(p):
    return ((p["proto"] == 6) & ((p["flags"] & 0x12) == 2)) | ((p["nfr"] > 0) & (p["dp"] == 502))


def incidents(alerts):
    """Join repeated alerts: same check and subject with gaps of at most 30 minutes."""
    a = alerts.sort_values(["check", "subject", "w"]).reset_index(drop=True)
    new = (a.check != a.check.shift()) | (a.subject != a.subject.shift()) | ((a.w - a.w.shift()) * WINDOW > INCIDENT_GAP)
    a["incident"] = new.cumsum()
    return a.groupby("incident").agg(check=("check", "first"), subject=("subject", "first"), first=("w", "min"), last=("w", "max"), windows=("w", "size")).reset_index(drop=True)
