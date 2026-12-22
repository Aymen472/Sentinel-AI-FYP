"""Unattended v11n run: downloads -> Java flows -> labels -> training (Mon-Thu bundle) -> Friday evaluation -> table.

Start with pythonw.exe: the process then has no console window that could be closed by accident (on 2026-12-21 09:20
the downloads and the docker client ended together with a console-close/Ctrl-C exit code). Every step is resumable and
is retried; a second copy exits at once. Changes no power setting and starts/stops no other service.
Guards: waits while java_cfm_out_days.PAUSE exists and, for training, while the PC runs on battery. When C: (Docker
disk) has under 3.5 GB free, day_pipeline.py lets Java read parts over the file share instead of copying them. It never deploys anything. Log: v11n_supervisor.log
"""
import ctypes
import json
import msvcrt
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ML = HERE.parents[2] / "phase-2" / "sentinel-ai-ml"
PY = ML / ".venv-team" / "Scripts" / "python.exe"
RUN = ML / "runs" / "cicids_v11n_live"
JAVA = ML / "data" / "cicids2017_java"
PAUSE = HERE / "java_cfm_out_days.PAUSE"
EVAL = HERE / "v11n_friday_java_eval.json"
NO_WINDOW = 0x08000000


def log(m):
    with open(HERE / "v11n_supervisor.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {m}\n")


class _Power(ctypes.Structure):
    _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("pct", ctypes.c_ubyte), ("saver", ctypes.c_ubyte),
                ("life", ctypes.c_ulong), ("full", ctypes.c_ulong)]


def on_battery():
    p = _Power()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(p))
    return p.ac == 0


def wait_ok(need_ac):
    said = None
    while True:
        why = "PAUSE file" if PAUSE.exists() else "on battery" if need_ac and on_battery() else None
        if why is None:
            if said:
                log("wait over")
            return
        if why != said:
            log(f"waiting: {why}")
            said = why
        time.sleep(30)


def step(name, args, cwd, env=None, need_ac=False, tries=50):
    """Run one resumable step until it exits 0. Fast failures (< 10 min) stop after `tries`."""
    fails = 0
    while True:
        wait_ok(need_ac)
        t = time.time()
        log(f"{name}: start")
        with open(HERE / f"v11n_{name}_stdout.txt", "a", encoding="utf-8") as f:
            rc = subprocess.run([str(PY), *map(str, args)], cwd=cwd, stdout=f, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})},
                                creationflags=NO_WINDOW).returncode
        log(f"{name}: exit {rc} after {time.time() - t:.0f} s")
        if rc == 0:
            return
        fails = fails + 1 if time.time() - t < 600 else 1
        if fails >= tries:
            raise RuntimeError(f"{name} failed {fails} times")
        time.sleep(60)


def constant_columns():
    """Flow columns with one single value in all usable Mon-Thu Java rows. Friday is not looked at."""
    f = RUN / "constant_columns_monthu.json"
    if f.exists():
        return json.loads(f.read_text())["zeroed"]
    sys.path.insert(0, str(ML))
    import pandas as pd
    import generalisation_v6 as G
    import train_cicids_lodo_v5_candidate as V5
    cols, seen = G.cicids_features(), {}
    for d in ("monday", "tuesday", "wednesday", "thursday"):
        x = pd.read_csv(JAVA / f"{d}.csv", low_memory=False).rename(columns=V5.IMPROVED_TO_V4)
        x = x[x["Label"] != "DROP"]
        for c in cols:
            seen.setdefault(c, set()).update(x[c].dropna().unique()[:2].tolist())
    z = [c for c in cols if len(seen[c]) <= 1]
    f.write_text(json.dumps({"rule": "one single value in all labelled Mon-Thu Java rows", "zeroed": z}, indent=1))
    log(f"constant columns: {z}")
    return z


def table():
    """One comparison table on the same labelled Friday Java flows."""
    ev = json.loads(EVAL.read_text())["models"]
    cal = json.loads((HERE / "v11_calibrate_java.json").read_text())["calibration"]["monday"]
    rows = [("v4 + subflow adapter (frozen)", ev["v4_subflow_adapter"]["op_frozen"])]
    rows += [(f"v11j {b} java5", cal[b]["java5"]["friday"]) for b in ("bundle_monthu", "bundle_all")]
    rows += [(f"v11n bundle_monthu {op}", ev["cicids_v11n_live/bundle_monthu"][op]) for op in ("op1", "op5")]
    fams = ["DDoS", "PortScan", "Botnet"]
    out = ["| Model | Friday FPR [95%] | benign n | " + " | ".join(fams) + " | Pooled |", "|---" * 7 + "|"]
    w = lambda k, n, i: f"{100 * k / n:.2f}% ({k}/{n}) [{100 * i[0]:.2f}, {100 * i[1]:.2f}]"  # noqa: E731
    for name, r in rows:
        i = r["fpr_wilson95"]
        out.append(f"| {name} | {100 * r['fpr']:.3f}% [{100 * i[0]:.3f}, {100 * i[1]:.3f}] | {r['benign_flows']} | "
                   + " | ".join(w(r["families"][f]["tp"], r["families"][f]["n"], r["families"][f]["wilson95"]) for f in fams)
                   + f" | {100 * r['pooled_recall']:.2f}% |")
    (RUN / "friday_table.md").write_text("\n".join(out) + "\n", encoding="utf-8")


def main():
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # no idle sleep; closing the lid still suspends the PC
    log(f"supervisor start pid {os.getpid()}")
    state = [HERE / f"java_cfm_out_{d}_full" / "state.json" for d in ("tuesday", "wednesday", "thursday")]
    if not all(f.exists() and json.loads(f.read_text())["merged"] for f in state):
        step("convert", ["day_pipeline.py"], HERE)
    marks = JAVA / "labelling_v2.done"  # v2 = every flow kept, unusable ones marked DROP
    if not marks.exists():
        step("label", ["build_cicids_java_days.py"], ML, tries=3)
        marks.write_text(datetime.now().isoformat())
    RUN.mkdir(parents=True, exist_ok=True)
    env = {"V11_LIVE_RUN": str(RUN), "V11_SOURCE": "java", "V11_ZERO_FEATURES": ",".join(constant_columns())}
    if not (RUN / "protocol.json").exists():
        step("protocol", ["train_v11_live.py", "protocol"], ML, env, tries=3)
    if not (RUN / "evaluation_monthu.json").exists():
        step("train", ["train_v11_live.py", "monthu"], ML, env, need_ac=True, tries=4)
    if not EVAL.exists():
        step("eval", ["v11_friday_java_eval.py"], HERE,
             {"V11_EVAL_RUNS": "cicids_v11n_live", "V11_EVAL_OUT": EVAL.name}, need_ac=True, tries=4)
    table()
    log("SUPERVISOR_DONE")


if __name__ == "__main__":
    lock = open(HERE / "v11n_supervisor.lock", "w")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.exit("already running")
    try:
        main()
    except BaseException as exc:
        log(f"SUPERVISOR_FAILED {type(exc).__name__}: {exc}")
        raise
