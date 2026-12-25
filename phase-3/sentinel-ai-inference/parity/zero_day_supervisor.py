"""Unattended 25 Dec 2026 zero-day study run (start with pythonw.exe: no console window to close by accident).

Steps, each resumable and skipped when its output exists:
  1. train v11u (phase-2 train_v11u_live.py)
  2. v11 scores (v11j, v11n, v11u) for lab21, home23, cicids_friday
  3. when the CSE-CIC-IDS2018 Botnet-day download is complete: Java CICFlowMeter (Docker, offline, read-only input,
     heap 2g) per host pcap, copied into a container volume -> java_cfm_out_cse2018_bot/
  4. beacon_eval.py over every set (CSE included), v11 scores for cse18, zero_day_table.py
Heavy steps (1-3) wait while another thread's heavy job runs (insider study, other training) or the PC is on battery,
for at most MAX_WAIT_S, then go ahead. A second copy exits at once. Deploys nothing; starts/stops no service.
Log: zero_day_supervisor.log
"""
import ctypes
import msvcrt
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ML = HERE.parents[2] / "phase-2" / "sentinel-ai-ml"
PY = ML / ".venv-team" / "Scripts" / "python.exe"
V11U = ML / "runs" / "cicids_v11u_live" / "bundle_monthu_local" / "v11_config.json"
PCAPS = ML / "data" / "cse2018_bot_pcap"
CSE_OUT = HERE / "java_cfm_out_cse2018_bot"
V11 = HERE / "_v11_cache"
NO_WINDOW = 0x08000000
OTHERS = ("cert_eval", "score_friday_ai", "train_")  # live_test.py (insider) only waits: ~5 MB, no CPU
MAX_WAIT_S = 5400
EXPECTED_HOSTS = 14


def log(m):
    with open(HERE / "zero_day_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


def on_battery():
    class S(ctypes.Structure):
        _fields_ = [("ac", ctypes.c_byte), ("flag", ctypes.c_byte), ("pct", ctypes.c_byte), ("r", ctypes.c_byte),
                    ("life", ctypes.c_ulong), ("full", ctypes.c_ulong)]
    s = S()
    return bool(ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s))) and s.ac == 0


def others_busy():
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "Get-CimInstance Win32_Process -Filter \"Name like 'python%' or Name='java.exe'\" | "
                              "% { $_.CommandLine }"], capture_output=True, text=True, timeout=120,
                             creationflags=NO_WINDOW).stdout
    except Exception:
        return False
    mine = ("zero_day_supervisor", "train_v11u_live", "score_sets_v11", "beacon_eval", "cse2018_bot_fetch",
            "fetch_zip_member")
    return any(any(o in line for o in OTHERS) and not any(m in line for m in mine) for line in out.splitlines())


def wait_heavy(step):
    t0 = time.time()
    while time.time() - t0 < MAX_WAIT_S:
        bat, busy = on_battery(), others_busy()
        if not bat and not busy:
            return
        log(f"{step}: waiting (battery={bat}, other heavy job={busy})")
        time.sleep(120)
    log(f"{step}: waited {MAX_WAIT_S} s, going ahead")


def run(step, args, cwd, tries=3):
    for i in range(tries):
        log(f"{step}: start {' '.join(str(a) for a in args)} (try {i + 1})")
        with open(HERE / f"zero_day_{step}.log", "a", encoding="utf-8") as fh:
            r = subprocess.run([str(a) for a in args], cwd=str(cwd), stdout=fh, stderr=subprocess.STDOUT,
                               creationflags=NO_WINDOW)
        log(f"{step}: exit {r.returncode}")
        if r.returncode == 0:
            return True
        time.sleep(60)
    return False


def have(name, models=("v11j", "v11n", "v11u")):
    return all((V11 / f"{name}__{m}.npz").exists() for m in models)


def fetch_done():
    return len(list(PCAPS.glob("*.pcap.json"))) >= EXPECTED_HOSTS


def main():
    lock = open(HERE / "zero_day_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit(0)
    log("supervisor started")
    if not V11U.exists():
        wait_heavy("train")
        run("train", [PY, ML / "train_v11u_live.py"], ML)
    for s in ("lab21", "home23", "cicids_friday"):
        if not have(s):
            wait_heavy(f"score_{s}")
            run(f"score_{s}", [PY, HERE / "score_sets_v11.py", s], HERE)
    while not fetch_done():
        log(f"waiting for CSE download ({len(list(PCAPS.glob('*.pcap.json')))}/{EXPECTED_HOSTS})")
        time.sleep(300)
    CSE_OUT.mkdir(exist_ok=True)
    for p in sorted(PCAPS.glob("*.pcap")):
        done = CSE_OUT / f"{p.name}_Flow.csv.done"  # a CSV without this marker may be half written
        if done.exists():
            continue
        wait_heavy(f"java_{p.stem}")
        # Java reads and writes the Windows-share mount slowly (small reads/writes). As in monday_pipeline.py, the
        # pcap is copied in bulk into a container volume, Java writes its CSV there, and the CSV is copied out.
        name = f"zd-{p.stem.replace('.', '-')}"
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, creationflags=NO_WINDOW)
        ok = run("java", ["docker", "run", "--name", name, "--network", "none", "--memory", "2600m",
                          "-e", "JAVA_TOOL_OPTIONS=-Xmx2g", "-v", f"{p}:/in/x.pcap:ro", "-v", "/fout",
                          "--entrypoint", "sh", "sentinel-cicflowmeter:98a5eba", "-c",
                          "cp /in/x.pcap /fout/in.pcap && java -Djava.library.path=/opt/cfm/lib/native "
                          "-cp '/opt/cfm/lib/*' cic.cs.unb.ca.ifm.Cmd /fout/in.pcap /fout; s=$?; rm -f /fout/in.pcap; "
                          "exit $s"], HERE, tries=2)
        ok = ok and subprocess.run(["docker", "cp", f"{name}:/fout/in.pcap_Flow.csv",
                                    str(CSE_OUT / f"{p.name}_Flow.csv")], creationflags=NO_WINDOW).returncode == 0
        subprocess.run(["docker", "rm", "-v", name], capture_output=True, creationflags=NO_WINDOW)
        if ok:
            done.write_text(datetime.now().isoformat(), encoding="utf-8")
    wait_heavy("final")
    run("beacon", [PY, HERE / "beacon_eval.py"], HERE)
    if not have("cse18"):
        run("score_cse18", [PY, HERE / "score_sets_v11.py", "cse18"], HERE)
    run("table", [PY, HERE / "zero_day_table.py"], HERE)
    log("ZERO_DAY_DONE")


if __name__ == "__main__":
    main()
