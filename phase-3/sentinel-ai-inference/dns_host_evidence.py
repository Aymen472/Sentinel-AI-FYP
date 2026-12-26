"""DNS-based host evidence (zero-day R4, research module; not wired into the live path).

Infected hosts often talk to addresses they never looked up in DNS: a hard-coded C2 address, or scanning and spam
targets. They also look up many names that do not exist (NXDOMAIN; for example generated domain names). Normal
browsing almost always resolves a name first. Per flow (host = the flow's Src IP) and over the 30 minutes up to the
flow, this module gives:
  unresolved_share  share of the host's outbound flows to public addresses whose destination was not in any DNS answer
                    the host received earlier (DNS/NTP/NetBIOS/mDNS/SSDP ports left out; first WARMUP_S of each host
                    left out, because a capture can start with names already cached)
  nx_share          share of the host's DNS responses that were NXDOMAIN (needs at least MIN_DNS responses)
  n_domains         distinct names the host looked up
DNS records come from the pcap with tshark (Wireshark). No address, name or port number is used as a feature.
"""
from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
WINDOW_S = 1800
WARMUP_S = 600
MIN_DNS = 5
SKIP_PORTS = {53, 123, 137, 138, 5353, 1900, 5355}


def dns_records(pcap: Path, out_csv: Path) -> pd.DataFrame:
    """DNS responses: t (epoch s), client (who received the answer), rcode, qname, answers (';'-joined A records)."""
    if not out_csv.exists():
        cmd = [TSHARK, "-r", str(pcap), "-n", "-Y", "dns.flags.response==1 && ip", "-T", "fields", "-E", "separator=|",
               "-E", "aggregator=;", "-e", "frame.time_epoch", "-e", "ip.dst", "-e", "dns.flags.rcode",
               "-e", "dns.qry.name", "-e", "dns.a"]
        tmp = out_csv.with_suffix(".part")
        with open(tmp, "w", encoding="utf-8") as fh:
            r = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, text=True,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        # A capture whose last packet is cut short (as published) still gives every complete packet; any other
        # tshark error is fatal.
        if r.returncode != 0 and "cut short in the middle of a packet" not in (r.stderr or ""):
            raise subprocess.CalledProcessError(r.returncode, cmd, stderr=r.stderr)
        tmp.replace(out_csv)
    df = pd.read_csv(out_csv, sep="|", header=None, names=["t", "client", "rcode", "qname", "answers"],
                     dtype=str, keep_default_na=False, quoting=3)
    df["t"] = pd.to_numeric(df["t"], errors="coerce")
    df["rcode"] = pd.to_numeric(df["rcode"].str.split(";").str[0], errors="coerce").fillna(-1).astype(int)
    df["qname"] = df["qname"].str.split(";").str[0].str.lower()
    return df.dropna(subset=["t"]).reset_index(drop=True)


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved
                or a.is_unspecified or ip.endswith(".255"))


def _rolling(host_t, ev_t, ev_num, ev_den, window_s):
    """For each time in host_t: sum of ev_num and ev_den over events with time in (t - window, t]."""
    o = np.argsort(ev_t, kind="mergesort")
    et, cn, cd = ev_t[o], np.r_[0, np.cumsum(ev_num[o])], np.r_[0, np.cumsum(ev_den[o])]
    hi = np.searchsorted(et, host_t, side="right")
    lo = np.searchsorted(et, host_t - window_s, side="right")
    return cn[hi] - cn[lo], cd[hi] - cd[lo]


def evidence(src, dst, dport, t, dns: pd.DataFrame, window_s=WINDOW_S) -> pd.DataFrame:
    """Per-flow host evidence. src/dst/dport/t arrays (t epoch seconds, NaN allowed)."""
    src = np.asarray(src).astype(str)
    dst = np.asarray(dst).astype(str)
    dport = np.asarray(dport).astype(float)
    t = np.asarray(t, dtype="float64")
    n = len(src)
    out = pd.DataFrame({"unresolved_share": np.zeros(n), "nx_share": np.zeros(n), "n_domains": np.zeros(n)})
    pub_cache = {}
    is_pub = np.array([pub_cache.setdefault(d, _public(d)) for d in dst])
    # first time each (client, address) was resolved
    res = {}
    for c, ti, ans in zip(dns["client"].to_numpy(), dns["t"].to_numpy(), dns["answers"].to_numpy()):
        if ans:
            for a in ans.split(";"):
                k = (c, a)
                if k not in res or ti < res[k]:
                    res[k] = ti
    dns_by = {c: g for c, g in dns.groupby("client", sort=False)}
    order = pd.Series(np.arange(n)).groupby(src).indices
    for h, idx in order.items():
        idx = np.asarray(idx)
        ht = t[idx]
        ok = np.isfinite(ht)
        if not ok.any():
            continue
        t0 = np.nanmin(ht)
        cand = ok & is_pub[idx] & ~np.isin(dport[idx], list(SKIP_PORTS)) & (ht >= t0 + WARMUP_S)
        unres = np.array([cand[j] and not (res.get((h, dst[i]), np.inf) <= ht[j]) for j, i in enumerate(idx)])
        num, den = _rolling(ht, ht[cand], unres[cand].astype(float), np.ones(int(cand.sum())), window_s)
        out.loc[idx, "unresolved_share"] = np.where(den > 0, num / np.maximum(den, 1), 0.0)
        g = dns_by.get(h)
        if g is not None and len(g):
            gt = g["t"].to_numpy()
            nx, tot = _rolling(ht, gt, (g["rcode"].to_numpy() == 3).astype(float), np.ones(len(g)), window_s)
            out.loc[idx, "nx_share"] = np.where(tot >= MIN_DNS, nx / np.maximum(tot, 1), 0.0)
            names = g["qname"].to_numpy()
            o = np.argsort(gt, kind="mergesort")
            gt, names = gt[o], names[o]
            ut = np.unique(ht[np.isfinite(ht)])
            lo, hi = np.searchsorted(gt, ut - window_s, "right"), np.searchsorted(gt, ut, "right")
            cnt = np.array([len(set(names[a:b])) if b > a else 0 for a, b in zip(lo, hi)], dtype=float)
            nd = np.zeros(len(idx))
            fin = np.isfinite(ht)
            nd[fin] = cnt[np.searchsorted(ut, ht[fin])]
            out.loc[idx, "n_domains"] = nd
    return out
