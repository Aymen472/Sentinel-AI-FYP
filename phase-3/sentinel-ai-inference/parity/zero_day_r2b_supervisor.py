"""Unattended zero-day round 2b (start with pythonw.exe, after the R2b pre-registration is committed). Resumable.
  1. Java CICFlowMeter on the six R2b pcaps (in-container copy; heap 2g) -> java_cfm_out_ctu13_r2b/<key>.pcap_Flow.csv
  2. payload check: share of flows with non-zero payload bytes per capture (logged; stops if any capture is all zero)
  3. v11 + beacon v2 scores for ctu_r2b, then zero_day_r2b_table.py
Log: zero_day_r2b_supervisor.log
"""
import msvcrt
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_r2_supervisor as R2  # noqa: E402
import zero_day_sets as Z  # noqa: E402

PCAPS = R2.ML / "data" / "ctu13_r2b"
OUT = Z.R2B_FLOWS


def log(m):
    with open(HERE / "zero_day_r2b_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


R2.log = log


def main():
    lock = open(HERE / "zero_day_r2b_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit(0)
    log("supervisor started")
    OUT.mkdir(exist_ok=True)
    for key in Z.R2B:
        p, dst = PCAPS / f"{key}.pcap", OUT / f"{key}.pcap_Flow.csv"
        if Path(str(dst) + ".done").exists():
            continue
        R2.wait_heavy(f"java_{key}")
        name = f"zd2b-{key.replace('_', '-')}"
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
    for key in Z.R2B:
        d = pd.read_csv(OUT / f"{key}.pcap_Flow.csv", usecols=lambda c: c.strip() in
                        ("Total Length of Fwd Packet", "Total Length of Bwd Packet"))
        nz = float((d.sum(axis=1) > 0).mean())
        log(f"payload check {key}: {len(d)} flows, non-zero payload share {nz:.3f}")
        if nz == 0:
            bad.append(key)
    if bad:
        log(f"STOP: captures with no payload bytes {bad}")
        return
    R2.run("score_r2b", [R2.PY, HERE / "score_sets_v11.py", "ctu_r2b"], HERE)
    R2.run("b2_r2b", [R2.PY, HERE / "beacon_v2_score.py", "ctu_r2b"], HERE)
    R2.run("table_r2b", [R2.PY, HERE / "zero_day_r2b_table.py"], HERE)
    log("ZERO_DAY_R2B_DONE")


if __name__ == "__main__":
    main()
