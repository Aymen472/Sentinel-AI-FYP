"""R5 design exploration on SEEN data only (R2b, R3, R4 CTU sets; owner lab/home TRAIN halves).
Per host channel (src -> dst IP): how persistent is it (distinct 15-min bins in a 6-hour window), was dst ever answered
in the host's DNS before the flow, is dst public. Prints per-host maxima for infected vs normal hosts."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import zero_day_sets as Z  # noqa: E402
from dns_host_evidence import _public, dns_records  # noqa: E402

DNS = HERE / "_dns_cache"
BIN, WIN = 900, 6 * 3600


def resolved_sets(dns):
    out = {}
    for c, a, t in zip(dns["client"].astype(str), dns["answers"].fillna("").astype(str), dns["t"]):
        for ip in a.split(";"):
            if ip:
                out.setdefault((c, ip), t)  # first time ip was answered to client
    return out


def host_stats(df, dns):
    res = resolved_sets(dns) if dns is not None else {}
    d = df[["Src IP", "Dst IP", "_s"]].dropna()
    d = d.assign(bin=(d["_s"] // BIN).astype("int64"))
    rows = []
    for (s, t_), g in d.groupby(["Src IP", "Dst IP"], sort=False):
        if not _public(str(t_)):
            continue
        b = np.unique(g["bin"].to_numpy())
        # max distinct bins inside any 6-hour window
        j = np.searchsorted(b, b + WIN // BIN, side="left")
        mx = int((j - np.arange(len(b))).max())
        first = g["_s"].min()
        r = res.get((str(s), str(t_)))
        rows.append((str(s), str(t_), mx, r is not None and r <= first + 1, len(g)))
    return pd.DataFrame(rows, columns=["host", "dst", "bins6h", "resolved", "flows"])


def main():
    out = []
    for name in ("ctu_r2b", "ctu_r3", "ctu_r4", "lab21", "home23"):
        df = Z.load(name, usecols=lambda c: c.strip() in ("Src IP", "Dst IP", "Timestamp", "Label"))
        df = df.assign(_s=(df["_t"].astype("int64") / 1e9).where(df["_t"].notna()))
        if name in ("lab21", "home23"):
            df = df[df["half"].eq("train")]
        sites = df["_file"].unique() if "_file" in df else [name]
        for site in sites:
            x = df[df["_file"] == site] if "_file" in df else df
            f = DNS / (f"{name}__{site}.csv")
            dns = dns_records(None, f) if f.exists() else None
            hs = host_stats(x, dns)
            bad = set(x.loc[x["attack"], "Src IP"].astype(str)) & set(x.loc[x["attack"], "Dst IP"].astype(str)) \
                if False else None
            att_hosts = set(x.loc[x["attack"], "Src IP"].astype(str))
            ben_hosts = set(x.loc[x["benign"], "Src IP"].astype(str)) - att_hosts
            for h, g in hs.groupby("host"):
                kind = "infected" if (h in att_hosts and str(site).startswith(("bot", "mal"))) else (
                    "normal" if h in ben_hosts else None)
                if kind is None:
                    continue
                u = g[~g["resolved"]]
                out.append({"set": name, "site": site, "host": h, "kind": kind,
                            "max_bins6h_any": int(g["bins6h"].max()),
                            "max_bins6h_unresolved": int(u["bins6h"].max()) if len(u) else 0,
                            "n_unres_ge8": int((u["bins6h"] >= 8).sum()),
                            "n_unres_ge16": int((u["bins6h"] >= 16).sum()),
                            "dns": dns is not None, "flows": int(g["flows"].sum())})
    r = pd.DataFrame(out)
    r.to_csv(HERE / "zero_day_r5_explore.csv", index=False)
    pd.set_option("display.width", 200)
    big = r[r["flows"] >= 50]
    print(big[big.kind == "infected"].to_string())
    for k in ("normal",):
        b = big[big.kind == k]
        print(k, len(b), "hosts; share with any unresolved channel >= 8 bins:",
              round((b["n_unres_ge8"] > 0).mean(), 3), ">=16:", round((b["n_unres_ge16"] > 0).mean(), 3))
        print(b.groupby("set")[["n_unres_ge8", "n_unres_ge16"]].apply(lambda g: (g > 0).mean()).round(3))


if __name__ == "__main__":
    main()
