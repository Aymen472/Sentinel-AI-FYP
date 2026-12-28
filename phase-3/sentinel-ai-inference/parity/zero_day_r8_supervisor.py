"""R8 design runner (ZERO_DAY_ROUNDS.md R8): prep every seen set, the extra benign samples, then the design, each step
in its own process behind the shared gate (AC power, free RAM, no CNI lab test, no HOLD file). Log:
zero_day_r8_supervisor.log. Never touches the R8 test files."""
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import zero_day_r6_gate as G  # noqa: E402
import zero_day_r8_table as T  # noqa: E402

LOG = HERE / "zero_day_r8_supervisor.log"


def log(m):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {m}\n")


def step(name, args):
    if name.startswith("prep_") and (T.CACHE / f"{name[5:]}.npz").exists():
        return True
    G.wait_ok(f"r8_{name}")
    log(f"{name}: start")
    with open(HERE / f"zero_day_r8_{name}.out", "w", encoding="utf-8") as out:
        r = subprocess.run([G.PY, str(HERE / "zero_day_r8_table.py")] + args, cwd=HERE, stdout=out,
                           stderr=subprocess.STDOUT, creationflags=0x08000000)
    log(f"{name}: exit {r.returncode}")
    return r.returncode == 0


def main():
    log("supervisor started")
    for n in list(T.CTU) + list(T.OWNER):
        if not step(f"prep_{n}", ["prep", n]):
            log(f"STOP: prep {n} failed"); return
    if not step("prep_extra", ["prep_extra"]):
        log("STOP: prep_extra failed"); return
    if not step("design", ["design"]):
        log("STOP: design failed"); return
    log("ZERO_DAY_R8_DESIGN_DONE")


if __name__ == "__main__":
    main()
