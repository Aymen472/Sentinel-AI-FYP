"""Unattended zero-day round 2 (start with pythonw.exe). Resumable; each step is skipped when its output exists.
  1. Java CICFlowMeter on the 3 CTU-13 captures (pcap copied into a container volume; heap 2g) - flows only,
     nothing is scored until step 6
  2. beacon v2 training (beacon_v2_train.py)
  3. v11m training (train_v11u_live.py with owner + CSE-2018 benign sets, run cicids_v11m_live)
  4. v11 scores (v11m) for lab21, home23; beacon v2 scores for lab21, home23
  5. the R2 table code is ready; then, LAST, the pre-registered final set:
  6. v11 + beacon v2 scores for ctu13 and zero_day_r2_table.py
Heavy steps wait while another thread's heavy job or verify runs, or on battery (max 90 min each).
Log: zero_day_r2_supervisor.log
"""
import msvcrt
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_supervisor as S1  # noqa: E402  (helpers: on_battery, others_busy)

ML = S1.ML
PY = S1.PY
PCAPS = ML / "data" / "ctu13_r2"
CTU_OUT = HERE / "java_cfm_out_ctu13_r2"
B2RUN = ML / "runs" / "beacon_v2" / "beacon_v2_config.json"
V11M = ML / "runs" / "cicids_v11m_live" / "bundle_monthu_multi" / "v11_config.json"
NO_WINDOW = S1.NO_WINDOW
S1.OTHERS = S1.OTHERS + ("verify_all_phases",)


def log(m):
    with open(HERE / "zero_day_r2_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


def busy():
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "Get-CimInstance Win32_Process | % { $_.CommandLine }"], capture_output=True, text=True,
                             timeout=120, creationflags=NO_WINDOW).stdout
    except Exception:
        return False
    mine = ("zero_day_r2_supervisor", "beacon_v2_train", "train_v11u_live", "score_sets_v11", "beacon_v2_score",
            "zero_day_r2_table", "Get-CimInstance")
    keys = ("cert_eval", "score_friday_ai", "train_", "verify_all_phases.ps1")
    return any(any(k in l for k in keys) and not any(m in l for m in mine) for l in out.splitlines())


def wait_heavy(step):
    t0 = time.time()
    while time.time() - t0 < 5400:
        bat, b = S1.on_battery(), busy()
        if not bat and not b:
            return
        log(f"{step}: waiting (battery={bat}, other heavy job/verify={b})")
        time.sleep(120)
    log(f"{step}: waited 90 min, going ahead")


def run(step, args, cwd, env=None, tries=2):
    for i in range(tries):
        log(f"{step}: start (try {i + 1})")
        with open(HERE / f"zero_day_r2_{step}.log", "a", encoding="utf-8") as fh:
            r = subprocess.run([str(a) for a in args], cwd=str(cwd), stdout=fh, stderr=subprocess.STDOUT,
                               creationflags=NO_WINDOW, env={**os.environ, **(env or {})})
        log(f"{step}: exit {r.returncode}")
        if r.returncode == 0:
            return True
        time.sleep(60)
    return False


def main():
    lock = open(HERE / "zero_day_r2_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit(0)
    log("supervisor started")
    CTU_OUT.mkdir(exist_ok=True)
    for p in sorted(PCAPS.glob("s*/*.truncated.pcap")):
        dst = CTU_OUT / f"{p.name}_Flow.csv"
        if Path(str(dst) + ".done").exists():
            continue
        wait_heavy(f"java_{p.parent.name}")
        name = f"zd2-{p.parent.name}"
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, creationflags=NO_WINDOW)
        ok = run("java", ["docker", "run", "--name", name, "--network", "none", "--memory", "2600m",
                          "-e", "JAVA_TOOL_OPTIONS=-Xmx2g", "-v", f"{p}:/in/x.pcap:ro", "-v", "/fout",
                          "--entrypoint", "sh", "sentinel-cicflowmeter:98a5eba", "-c",
                          "cp /in/x.pcap /fout/in.pcap && java -Djava.library.path=/opt/cfm/lib/native "
                          "-cp '/opt/cfm/lib/*' cic.cs.unb.ca.ifm.Cmd /fout/in.pcap /fout; s=$?; rm -f /fout/in.pcap; "
                          "exit $s"], HERE)
        ok = ok and subprocess.run(["docker", "cp", f"{name}:/fout/in.pcap_Flow.csv", str(dst)],
                                   creationflags=NO_WINDOW).returncode == 0
        subprocess.run(["docker", "rm", "-v", name], capture_output=True, creationflags=NO_WINDOW)
        if ok:
            Path(str(dst) + ".done").write_text(datetime.now().isoformat(), encoding="utf-8")
    if not B2RUN.exists():
        wait_heavy("beacon_train")
        run("beacon_train", [PY, HERE / "beacon_v2_train.py"], HERE)
    if not V11M.exists():
        wait_heavy("v11m_train")
        run("v11m_train", [PY, ML / "train_v11u_live.py"], ML,
            env={"V11_LIVE_RUN": str(ML / "runs" / "cicids_v11m_live"), "V11U_SETS": "lab21,home23,cse18",
                 "V11U_BUNDLE": "bundle_monthu_multi"})
    for s in ("lab21", "home23"):
        wait_heavy(f"score_{s}")
        run(f"score_{s}", [PY, HERE / "score_sets_v11.py", s], HERE)
        run(f"b2_{s}", [PY, HERE / "beacon_v2_score.py", s], HERE)
    log("design data done; now the pre-registered final set (CTU-13)")
    wait_heavy("score_ctu13")
    run("score_ctu13", [PY, HERE / "score_sets_v11.py", "ctu13"], HERE)
    run("b2_ctu13", [PY, HERE / "beacon_v2_score.py", "ctu13"], HERE)
    run("table", [PY, HERE / "zero_day_r2_table.py"], HERE)
    log("ZERO_DAY_R2_DONE")


if __name__ == "__main__":
    main()
