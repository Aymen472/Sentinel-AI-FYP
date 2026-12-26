"""Unattended zero-day round 5 (start with pythonw.exe, after the R5 pre-registration is committed). Resumable.
  1. Java CICFlowMeter on the nine R5 pcaps (in-container copy; heap 2g) -> java_cfm_out_ctu_r5/<key>.pcap_Flow.csv
  2. payload check: share of flows with non-zero payload bytes per capture (logged; stops if any capture is all zero)
  3. v11 + beacon v2 scores for ctu_r5, then zero_day_r5_table.py test
Log: zero_day_r5_supervisor.log
"""
import msvcrt
import ipaddress
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_r2_supervisor as R2  # noqa: E402
import zero_day_sets as Z  # noqa: E402
sys.path.insert(0, str(HERE.parent))
from dns_host_evidence import _public as R2_public  # noqa: E402

PCAPS = R2.ML / "data" / "ctu_r5"


def _private_host(x: str) -> bool:
    try:
        a = ipaddress.ip_address(x)
    except ValueError:
        return False
    return a.is_private and not a.is_multicast and not a.is_unspecified
OUT = Z.R5_FLOWS


def log(m):
    with open(HERE / "zero_day_r5_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


R2.log = log


def main():
    lock = open(HERE / "zero_day_r5_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit(0)
    log("supervisor started")
    OUT.mkdir(exist_ok=True)
    for key in Z.R5:
        p, dst = PCAPS / f"{key}.pcap", OUT / f"{key}.pcap_Flow.csv"
        if Path(str(dst) + ".done").exists():
            continue
        R2.wait_heavy(f"java_{key}")
        name = f"zd5-{key.replace('_', '-')}"
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, creationflags=R2.NO_WINDOW)
        ok = R2.run("java", ["docker", "run", "--name", name, "--network", "none", "--memory", "2600m",
                             "-e", "JAVA_TOOL_OPTIONS=-Xmx2g", "-v", f"{p}:/in/x.pcap:ro", "-v", "/fout",
                             "--entrypoint", "sh", "sentinel-cicflowmeter:98a5eba", "-c",
                             "cp /in/x.pcap /fout/in.pcap && java -Djava.library.path=/opt/cfm/lib/native "
                             "-cp '/opt/cfm/lib/*' cic.cs.unb.ca.ifm.Cmd /fout/in.pcap /fout; s=$?; "
                             "rm -f /fout/in.pcap; exit $s"], HERE)
        ok = ok and subprocess.run(["docker", "cp", f"{name}:/fout/in.pcap_Flow.csv", str(dst)],
                                   creationflags=R2.NO_WINDOW).returncode == 0
        subprocess.run(["docker", "rm", "-v", name], capture_output=True, creationflags=R2.NO_WINDOW)
        if ok:
            Path(str(dst) + ".done").write_text(datetime.now().isoformat(), encoding="utf-8")
    bad = []
    for key in Z.R5:
        d = pd.read_csv(OUT / f"{key}.pcap_Flow.csv", usecols=lambda c: c.strip() in
                        ("Total Length of Fwd Packet", "Total Length of Bwd Packet"))
        nz = float((d.sum(axis=1) > 0).mean())
        log(f"payload check {key}: {len(d)} flows, non-zero payload share {nz:.3f}")
        if nz == 0:
            bad.append(key)
    if bad:
        log(f"STOP: captures with no payload bytes {bad}")
        return
    # R4 lesson (pre-registered for R5): the README host must be the host with the most flows to public addresses
    for key, (host, kind) in Z.R5.items():
        d = pd.read_csv(OUT / f"{key}.pcap_Flow.csv", usecols=lambda c: c.strip() in ("Src IP", "Dst IP", "Protocol"))
        d.columns = d.columns.str.strip()
        # Fix 2026-12-27 (before any scoring): rows with Protocol 0 are non-IP frames that CICFlowMeter misreads
        # (fake addresses such as 8.6.0.1 -> 8.0.6.4), and the README host is a local host, so only private
        # source addresses count.
        d = d[(d["Protocol"] != 0) & d["Src IP"].astype(str).map(_private_host)]
        pub = d[[R2_public(x) for x in d["Dst IP"].astype(str)]]
        top = pub["Src IP"].astype(str).value_counts()
        busiest = top.index[0] if len(top) else None
        log(f"host check {key}: README host {host}, busiest public-traffic host {busiest} "
            f"({int(top.iloc[0]) if len(top) else 0} flows; README host {int(top.get(host, 0))})")
        if busiest not in host.split(","):
            bad.append(key)
    if bad:
        log(f"STOP: README host is not the busiest public-traffic host in {bad}; apply the R5 replacement rule")
        return
    R2.run("score_r5", [R2.PY, HERE / "score_sets_v11.py", "ctu_r5"], HERE)
    R2.run("b2_r5", [R2.PY, HERE / "beacon_v2_score.py", "ctu_r5"], HERE)
    if not R2.run("table_r5", [R2.PY, HERE / "zero_day_r5_table.py", "test"], HERE):
        log("STOP: table_r5 failed")
        return
    log("ZERO_DAY_R5_DONE")


if __name__ == "__main__":
    main()
