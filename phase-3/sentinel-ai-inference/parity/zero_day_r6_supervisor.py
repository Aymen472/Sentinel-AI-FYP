"""Unattended zero-day round 6 test (start with pythonw.exe AFTER zero_day_r6_design.json is committed). Resumable.
Every heavy step waits for the zero_day_r6_gate conditions (AC, >= 2.5 GB RAM, no CNI test, no HOLD file).
  1. Java CICFlowMeter on the eight R6 pcaps (in-container copy; heap 2g) -> java_cfm_out_ctu_r6/<key>.pcap_Flow.csv
  2. payload check (stops if any capture has no payload bytes)
  3. host check: a README-named host must be the busiest private host with flows to public addresses (Protocol-0
     rows ignored); where the README names no host, that busiest host becomes the label and is written to
     ctu_r6_hosts.json. The supervisor then STOPS ("HOSTS_WRITTEN") so the file is committed before any scoring;
     run it again afterwards.
  4. v11 + beacon v2 scores for ctu_r6, prep ctu_r6 windows, then zero_day_r6_table.py test (scored once)
Log: zero_day_r6_supervisor.log
"""
import ipaddress
import json
import msvcrt
import subprocess
import os
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_r2_supervisor as R2  # noqa: E402
import zero_day_r6_gate as G  # noqa: E402

# permanent services since 29-30 Dec 2026 (industrial CNI detector, citizen-database demo), not lab tests
G.CORE |= {"sentinel-testdb", "sentinel-cni-lab-screen-1", "sentinel-cni-lab-plant-1"}
import zero_day_sets as Z  # noqa: E402
sys.path.insert(0, str(HERE.parent))
from dns_host_evidence import _public  # noqa: E402

# R7 reuses the never-scored R6 test set (ZERO_DAY_ROUNDS.md R7): "python zero_day_r6_supervisor.py r7"
# R8 has its own test set (ZERO_DAY_ROUNDS.md R8): "python zero_day_r6_supervisor.py r8"
ROUND = sys.argv[1] if len(sys.argv) > 1 else "r6"
R8SET = ROUND in ("r8", "r9", "r10")  # R9 and R10 reuse the unconverted R8 test set
R14SET = ROUND == "r14"  # ZERO_DAY_R14_PREREG.md
R13SET = ROUND == "r13"  # ZERO_DAY_R13_PREREG.md
R11SET = ROUND in ("r11", "r12")  # R11 set (ZERO_DAY_R11_PREREG.md); R12 uses it, R11 failed at design
TS = "ctu_r14" if R14SET else "ctu_r13" if R13SET else "ctu_r11" if R11SET else "ctu_r8" if R8SET else "ctu_r6"
PCAPS = R2.ML / "data" / TS
OUT = Z.R14_FLOWS if R14SET else Z.R13_FLOWS if R13SET else Z.R11_FLOWS if R11SET else Z.R8_FLOWS if R8SET else Z.R6_FLOWS
README = Z.R14 if R14SET else Z.R13 if R13SET else Z.R11 if R11SET else Z.R8 if R8SET else Z.R6_README
HOSTS_FILE = None if (R8SET or R11SET or R13SET or R14SET) else Z.R6_HOSTS_FILE
# exporter memory setting (28 Dec 2026): 1200m heap gave a byte-identical CSV to 2g on mal_364_htbot
JHEAP = os.environ.get("ZD_JHEAP", "2g")
JMEM = os.environ.get("ZD_JMEM", "2600m")


def _private_host(x: str) -> bool:
    try:
        a = ipaddress.ip_address(x)
    except ValueError:
        return False
    return a.is_private and not a.is_multicast and not a.is_unspecified


def log(m):
    with open(HERE / "zero_day_r6_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


R2.log = log
G.log = log


def step(name, args):
    G.wait_ok(name)
    return R2.run(name, args, HERE)


def main():
    lock = open(HERE / "zero_day_r6_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit(0)
    log("supervisor started")
    log(f"round {ROUND}")
    if not (HERE / f"zero_day_{ROUND}_design.json").exists():
        log(f"STOP: zero_day_{ROUND}_design.json missing (design must be committed first)")
        return
    OUT.mkdir(exist_ok=True)
    for key in README:
        p, dst = PCAPS / f"{key}.pcap", OUT / f"{key}.pcap_Flow.csv"
        if Path(str(dst) + ".done").exists():
            continue
        G.wait_ok(f"java_{key}")
        name = f"zd6-{key.replace('_', '-')}"
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, creationflags=R2.NO_WINDOW)
        ok = R2.run("java", ["docker", "run", "--name", name, "--network", "none", "--memory", JMEM,
                             "-e", f"JAVA_TOOL_OPTIONS=-Xmx{JHEAP}", "-v", f"{p}:/in/x.pcap:ro", "-v", "/fout",
                             "--entrypoint", "sh", "sentinel-cicflowmeter:98a5eba", "-c",
                             "cp /in/x.pcap /fout/in.pcap && java -Djava.library.path=/opt/cfm/lib/native "
                             "-cp '/opt/cfm/lib/*' cic.cs.unb.ca.ifm.Cmd /fout/in.pcap /fout; s=$?; "
                             "rm -f /fout/in.pcap; exit $s"], HERE)
        ok = ok and subprocess.run(["docker", "cp", f"{name}:/fout/in.pcap_Flow.csv", str(dst)],
                                   creationflags=R2.NO_WINDOW).returncode == 0
        subprocess.run(["docker", "rm", "-v", name], capture_output=True, creationflags=R2.NO_WINDOW)
        if not ok:
            log(f"STOP: Java failed on {key}")
            return
        Path(str(dst) + ".done").write_text(datetime.now().isoformat(), encoding="utf-8")
    bad = []
    for key in README:
        d = pd.read_csv(OUT / f"{key}.pcap_Flow.csv", usecols=lambda c: c.strip() in
                        ("Total Length of Fwd Packet", "Total Length of Bwd Packet"))
        nz = float((d.sum(axis=1) > 0).mean())
        log(f"payload check {key}: {len(d)} flows, non-zero payload share {nz:.3f}")
        if nz == 0 or (R13SET and nz < 0.5) or (R14SET and README[key][1] == "attack" and nz < 0.5):  # R13/R14 rule
            bad.append(key)
    if bad:
        log(f"STOP: captures with no payload bytes {bad}")
        return
    found = {}
    for key, (host, kind) in README.items():
        d = pd.read_csv(OUT / f"{key}.pcap_Flow.csv", usecols=lambda c: c.strip() in ("Src IP", "Dst IP", "Protocol"))
        d.columns = d.columns.str.strip()
        d = d[(d["Protocol"] != 0) & d["Src IP"].astype(str).map(_private_host)]
        pub = d[[_public(x) for x in d["Dst IP"].astype(str)]]
        top = pub["Src IP"].astype(str).value_counts()
        busiest = top.index[0] if len(top) else None
        second = f"{top.index[1]} ({int(top.iloc[1])})" if len(top) > 1 else "-"
        log(f"host check {key}: README host {host}, busiest public-traffic host {busiest} "
            f"({int(top.iloc[0]) if len(top) else 0} flows; next {second})")
        if host is None:
            if busiest is None:
                bad.append(key)
            found[key] = busiest
        elif busiest != host:
            bad.append(key)
    if bad:
        log(f"STOP: host check failed in {bad}; apply the R6 replacement rule")
        return
    if HOSTS_FILE is None:
        pass
    elif not Z.R6_HOSTS_FILE.exists():
        Z.R6_HOSTS_FILE.write_text(json.dumps(found, indent=2), encoding="utf-8")
        log(f"HOSTS_WRITTEN {found}: commit ctu_r6_hosts.json, then run the supervisor again")
        return
    if HOSTS_FILE is not None and json.loads(Z.R6_HOSTS_FILE.read_text(encoding="utf-8")) != found:
        log("STOP: ctu_r6_hosts.json differs from the host check")
        return
    if not step(f"score_{TS}", [R2.PY, HERE / "score_sets_v11.py", TS]):
        log("STOP: score_r6 failed")
        return
    if not step(f"b2_{TS}", [R2.PY, HERE / "beacon_v2_score.py", TS]):
        log("STOP: b2_r6 failed")
        return
    if not (HERE / "_r6_cache" / f"{TS}.pkl").exists() and not step(
            f"prep_{TS}", [R2.PY, HERE / "zero_day_r6_table.py", "prep", TS]):
        log("STOP: prep ctu_r6 failed")
        return
    if not step(f"table_{ROUND}", [R2.PY, HERE / f"zero_day_{ROUND}_table.py", "test"]):
        log(f"STOP: table_{ROUND} failed")
        return
    log(f"ZERO_DAY_{ROUND.upper()}_DONE")


if __name__ == "__main__":
    main()
